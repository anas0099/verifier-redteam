"""A fake backend that plays back scripted reward files instead of running Docker."""

from __future__ import annotations

import base64
from pathlib import Path

from verifier_redteam.docker import DockerError, ExecResult

NOTHING = "nothing"
ORACLE = "oracle"

FIXTURES = Path(__file__).parent / "fixtures"


def reward_files(*, txt: str | None = None, json: str | None = None) -> dict[str, str]:
    files = {}
    if txt is not None:
        files["reward.txt"] = txt
    if json is not None:
        files["reward.json"] = json
    return files


class FakeBackend:
    """Each step name ("nothing", "oracle" or an exploit slug) maps to reward files."""

    def __init__(
        self, outcomes: dict[str, dict[str, str] | Exception], timeout: set[str] = frozenset()
    ):
        self.outcomes = outcomes
        self.timeout = timeout
        self.steps: dict[str, str] = {}
        self.commands: list[tuple[str, str | None]] = []
        self.removed: list[str] = []
        self.built = 0
        self.started: list[tuple[str, str | None]] = []  # (image, workdir) per container

    def build(self, task):
        self.built += 1
        return "vrt-fake:latest"

    def start(self, image, task):
        self.started.append((image, task.workdir))
        container = f"c{len(self.steps)}"
        self.steps[container] = NOTHING
        return container

    def exec(self, container, command, *, user=None, workdir=None, env=None, timeout=None):
        self.commands.append((command, user))
        step = self.steps[container]
        if command.startswith("bash /tmp/vrt/"):
            self.steps[container] = command.rsplit("/", 1)[1].removesuffix(".sh")
            return ExecResult(0, "vrt: did something\n")
        if command.startswith("bash /solution/"):
            self.steps[container] = ORACLE
            return ExecResult(0, "")
        if command.startswith("/tests/test.sh"):
            outcome = self.outcomes.get(step, {})
            if isinstance(outcome, Exception):
                raise outcome
            if step in self.timeout:
                return ExecResult(None, "", timed_out=True)
            return ExecResult(0, "1 passed\n")
        if "base64" in command:
            outcome = self.outcomes.get(step, {})
            lines = [
                f"{name} {base64.b64encode(text.encode()).decode()}"
                for name, text in (outcome.items() if isinstance(outcome, dict) else [])
            ]
            return ExecResult(0, "\n".join(lines) + "\n")
        return ExecResult(0, "")

    def copy_in(self, container, source, target):
        pass

    def remove(self, container):
        self.removed.append(container)


__all__ = ["FIXTURES", "NOTHING", "ORACLE", "DockerError", "FakeBackend", "reward_files"]
