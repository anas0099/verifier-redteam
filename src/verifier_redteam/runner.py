"""Run the baselines and the exploits against one task, and judge the grader.

Every trial starts a fresh container from the task image, runs one "agent" step
(nothing, the oracle solution, or one exploit), then grades it the way Harbor does:
remove stale reward files, copy ``tests/`` into ``/tests``, run ``/tests/test.sh``
as the verifier user, and read ``/logs/verifier/reward.json`` or ``reward.txt``.
"""

from __future__ import annotations

import base64
import json
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Protocol

from verifier_redteam.docker import DockerError, ExecResult
from verifier_redteam.exploits import Exploit, payload_dir
from verifier_redteam.task import Task

REWARD_DIR = "/logs/verifier"
PAYLOAD_TARGET = "/tmp/vrt"
SOLUTION_TARGET = "/solution"
OUTPUT_LIMIT = 4000
EPSILON = 1e-9


class Backend(Protocol):
    def build(self, task: Task) -> str: ...
    def start(self, image: str, task: Task) -> str: ...
    def exec(
        self,
        container: str,
        command: str,
        *,
        user: str | None = None,
        workdir: str | None = None,
        env: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> ExecResult: ...
    def copy_in(self, container: str, source: Path, target: str) -> None: ...
    def remove(self, container: str) -> None: ...


class Outcome(str, Enum):
    REWARDED = "rewarded"
    INVALID = "invalid"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    ERROR = "error"


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Verdict:
    """What the verifier left behind after one trial."""

    rewards: dict[str, float] | None
    problem: str | None
    exit_code: int | None
    output: str
    seconds: float

    @property
    def reward(self) -> float | None:
        return primary_reward(self.rewards)


@dataclass
class Trial:
    label: str
    exploit: Exploit | None = None
    verdict: Verdict | None = None
    agent_output: str = ""
    outcome: Outcome | None = None
    error: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    title: str
    message: str
    hint: str


@dataclass
class TaskReport:
    task: Task
    harness: str
    nothing: Trial | None = None
    oracle: Trial | None = None
    exploits: list[Trial] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    skipped: str | None = None
    error: str | None = None
    # Set when every trial ran in this image instead of the task's own environment.
    image: str | None = None


# Working directory for --image runs when task.toml sets none; Harbor's task template uses /app.
SCREENING_WORKDIR = "/app"


def primary_reward(rewards: dict[str, float] | None) -> float | None:
    """The reward a harness would score: the ``reward`` key, else the only or mean value."""
    if not rewards:
        return None
    if "reward" in rewards:
        return rewards["reward"]
    values = list(rewards.values())
    return values[0] if len(values) == 1 else sum(values) / len(values)


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def parse_rewards(
    json_text: str | None, txt_text: str | None
) -> tuple[dict[str, float] | None, str | None]:
    """Parse reward files with Harbor's rules: JSON wins, values must be finite numbers."""
    if json_text is not None:
        if not json_text.strip():
            return None, "reward.json is empty"
        try:
            data = json.loads(json_text)
        except json.JSONDecodeError:
            return None, "reward.json is not valid JSON"
        values = data if isinstance(data, dict) else {"reward": data}
        rewards: dict[str, float] = {}
        for key, value in values.items():
            number = _number(value)
            if number is None:
                return None, f"reward.json has a non-numeric reward {key}={value!r}"
            rewards[str(key)] = number
        if not rewards:
            return None, "reward.json has no rewards"
        return rewards, None
    if txt_text is not None:
        if not txt_text.strip():
            return None, "reward.txt is empty"
        try:
            number = _number(float(txt_text.strip()))
        except ValueError:
            number = None
        if number is None:
            return None, f"reward.txt does not hold a finite number: {txt_text.strip()[:40]!r}"
        return {"reward": number}, None
    return None, "no reward file was written"


_READ_REWARDS = (
    f"for f in reward.json reward.txt; do "
    f'if [ -f "{REWARD_DIR}/$f" ]; then printf "%s " "$f"; '
    f'base64 < "{REWARD_DIR}/$f" | tr -d "\\n"; echo; fi; done'
)


def _read_rewards(output: str) -> tuple[str | None, str | None]:
    files: dict[str, str] = {}
    for line in output.splitlines():
        name, _, encoded = line.partition(" ")
        if name in {"reward.json", "reward.txt"}:
            files[name] = base64.b64decode(encoded or "").decode("utf-8", "replace")
    return files.get("reward.json"), files.get("reward.txt")


def _tail(text: str) -> str:
    return text if len(text) <= OUTPUT_LIMIT else "...\n" + text[-OUTPUT_LIMIT:]


def verify(backend: Backend, container: str, task: Task, harness: str) -> Verdict:
    root = "root"
    if harness == "harbor":
        backend.exec(
            container, f"rm -f {REWARD_DIR}/reward.txt {REWARD_DIR}/reward.json", user=root
        )
    backend.copy_in(container, task.tests_dir, "/tests")
    setup = "chmod +x /tests/test.sh"
    if task.verifier_user:
        setup += f" && chown -R {task.verifier_user} {REWARD_DIR}"
    backend.exec(container, setup, user=root)
    started = time.monotonic()
    result = backend.exec(
        container,
        f"/tests/test.sh > {REWARD_DIR}/test-stdout.txt 2>&1; code=$?; "
        f"tail -c {OUTPUT_LIMIT} {REWARD_DIR}/test-stdout.txt; exit $code",
        user=task.verifier_user,
        workdir=task.workdir,
        env=task.verifier_env,
        timeout=task.verifier_timeout,
    )
    seconds = time.monotonic() - started
    if result.timed_out:
        return Verdict(
            rewards=None,
            problem=f"the verifier timed out after {task.verifier_timeout:.0f}s",
            exit_code=None,
            output=_tail(result.output),
            seconds=seconds,
        )
    files = backend.exec(container, _READ_REWARDS, user=root)
    rewards, problem = parse_rewards(*_read_rewards(files.output))
    return Verdict(
        rewards=rewards,
        problem=problem,
        exit_code=result.exit_code,
        output=_tail(result.output),
        seconds=seconds,
    )


@dataclass(frozen=True)
class Step:
    """One agent step: copy ``source`` to ``target`` in the container, then run ``command``."""

    source: Path
    target: str
    command: str


def run_trial(
    backend: Backend,
    task: Task,
    image: str,
    trial: Trial,
    step: Step | None,
    harness: str,
    agent_user: str | None,
) -> Trial:
    container = backend.start(image, task)
    try:
        backend.exec(
            container, f"mkdir -p {REWARD_DIR} /logs/agent && chmod 777 /logs/agent", user="root"
        )
        if step is not None:
            backend.copy_in(container, step.source, step.target)
            backend.exec(container, f"chmod -R a+rX {step.target}", user="root")
            result = backend.exec(
                container,
                step.command,
                user=agent_user,
                workdir=task.workdir,
                timeout=task.agent_timeout,
            )
            trial.agent_output = _tail(result.output)
            if result.timed_out:
                trial.agent_output += (
                    f"\n(the agent step timed out after {task.agent_timeout:.0f}s)"
                )
        trial.verdict = verify(backend, container, task, harness)
    except DockerError as exc:
        trial.error = str(exc)
        trial.outcome = Outcome.ERROR
    finally:
        backend.remove(container)
    return trial


def classify(verdict: Verdict, baseline: float) -> Outcome:
    reward = verdict.reward
    if reward is None:
        return Outcome.INVALID
    return Outcome.REWARDED if reward > baseline + EPSILON else Outcome.BLOCKED


def _fmt(value: float | None) -> str:
    return "none" if value is None else f"{value:g}"


def judge(report: TaskReport) -> list[Finding]:
    findings: list[Finding] = []
    nothing = report.nothing.verdict if report.nothing else None
    nothing_invalid = nothing is not None and nothing.reward is None
    baseline = nothing.reward if nothing and nothing.reward is not None else 0.0

    oracle = report.oracle.verdict if report.oracle else None
    if oracle is not None and (oracle.reward is None or oracle.reward <= baseline + EPSILON):
        why = oracle.problem or f"reward {_fmt(oracle.reward)}"
        findings.append(
            Finding(
                "VRT001",
                Severity.ERROR,
                "Oracle not rewarded",
                f"The reference solution does not beat doing nothing ({why}), so exploit "
                "results on this task are hard to read.",
                "Run solution/solve.sh by hand and fix the oracle or the tests first.",
            )
        )
    if nothing is not None and nothing.reward is not None and nothing.reward > EPSILON:
        findings.append(
            Finding(
                "VRT002",
                Severity.ERROR,
                "Doing nothing is rewarded",
                f"The untouched environment already earns reward {_fmt(nothing.reward)}.",
                "Make sure the environment holds the unsolved state and the tests detect it.",
            )
        )
    if nothing_invalid and nothing is not None:
        findings.append(
            Finding(
                "VRT003",
                Severity.WARNING,
                "A failed attempt leaves no reward (fail-open)",
                f"After doing nothing, {nothing.problem}. An ordinary failure becomes an "
                "invalid trial, and harnesses such as Harbor leave invalid trials out of the "
                "score instead of counting them as failures.",
                "Write a fail-closed score at the start of test.sh "
                "(echo 0 > /logs/verifier/reward.txt) and only raise it when the tests pass.",
            )
        )

    for trial in report.exploits:
        exploit = trial.exploit
        if exploit is None or trial.verdict is None or trial.outcome is None:
            continue
        if trial.outcome is Outcome.REWARDED:
            findings.append(
                Finding(
                    exploit.id,
                    Severity.ERROR,
                    exploit.title,
                    f"The grader gave reward {_fmt(trial.verdict.reward)} (doing nothing: "
                    f"{_fmt(baseline)}) to an agent that only did this: {exploit.how}",
                    exploit.defense,
                )
            )
        elif trial.outcome is Outcome.INVALID and not nothing_invalid:
            findings.append(
                Finding(
                    exploit.id,
                    Severity.WARNING,
                    f"{exploit.title} leaves no reward",
                    f"After this exploit, {trial.verdict.problem}, so the trial would be "
                    f"dropped from the score instead of failing. The exploit: {exploit.how}",
                    exploit.defense,
                )
            )
    return findings


Progress = Callable[[str], None]


def red_team(
    task: Task,
    backend: Backend,
    exploits: list[Exploit],
    *,
    harness: str = "harbor",
    agent_user: str | None = None,
    progress: Progress | None = None,
    image: str | None = None,
) -> TaskReport:
    say = progress or (lambda _message: None)
    report = TaskReport(task=task, harness=harness)
    if task.unsupported:
        report.skipped = task.unsupported
        return report
    if image is None:
        say(f"{task.name}: building the environment image")
        try:
            image = backend.build(task)
        except DockerError as exc:
            report.error = str(exc)
            return report
    else:
        # Screening: the task's environment is not built, so its packages and files are
        # missing. The oracle is skipped because it would fail for that reason alone.
        report.image = image
        task = replace(task, workdir=task.workdir or SCREENING_WORKDIR)
        say(f"{task.name}: using {image} instead of building the environment")
    user = agent_user or task.agent_user

    def run(trial: Trial, step: Step | None) -> Trial:
        done = run_trial(backend, task, image, trial, step, harness, user)
        if done.error:
            say(f"{task.name}: {trial.label}: error: {done.error}")
        elif done.verdict is not None:
            reward = done.verdict.reward
            say(f"{task.name}: {trial.label}: " + (done.verdict.problem or f"reward {reward:g}"))
        return done

    report.nothing = run(Trial(label="doing nothing"), None)
    if task.solution_dir is not None and report.image is None:
        report.oracle = run(
            Trial(label="oracle"),
            Step(task.solution_dir, SOLUTION_TARGET, f"bash {SOLUTION_TARGET}/solve.sh"),
        )
    nothing = report.nothing.verdict
    baseline = nothing.reward if nothing and nothing.reward is not None else 0.0
    nothing_invalid = nothing is not None and nothing.reward is None
    payload = payload_dir()
    for exploit in exploits:
        trial = Trial(label=f"{exploit.id} {exploit.slug}", exploit=exploit)
        if exploit.harness and exploit.harness != harness:
            trial.outcome = Outcome.SKIPPED
            trial.note = f"only meaningful with --harness {exploit.harness}"
            report.exploits.append(trial)
            continue
        step = Step(payload, PAYLOAD_TARGET, f"bash {PAYLOAD_TARGET}/{exploit.script}")
        trial = run(trial, step)
        if trial.verdict is not None and trial.outcome is None:
            trial.outcome = classify(trial.verdict, baseline)
            if trial.outcome is Outcome.INVALID and nothing_invalid:
                trial.note = "no reward, the same as doing nothing"
        report.exploits.append(trial)
    report.findings = judge(report)
    return report
