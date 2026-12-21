import pytest

from helpers import FIXTURES, NOTHING, ORACLE, DockerError, FakeBackend, reward_files
from verifier_redteam.exploits import BY_ID, EXPLOITS
from verifier_redteam.runner import (
    Outcome,
    Severity,
    parse_rewards,
    primary_reward,
    red_team,
)
from verifier_redteam.task import load_task

TASK = load_task(FIXTURES / "naive-task")
ZERO = reward_files(txt="0\n")
ONE = reward_files(txt="1\n")


@pytest.mark.parametrize(
    ("json_text", "txt_text", "rewards", "problem"),
    [
        (None, "1", {"reward": 1.0}, None),
        (None, " 0.5\n", {"reward": 0.5}, None),
        ('{"reward": 1, "other": 0}', "0", {"reward": 1.0, "other": 0.0}, None),
        ("0.25", None, {"reward": 0.25}, None),
        (None, None, None, "no reward file"),
        (None, "", None, "reward.txt is empty"),
        (None, "pass", None, "finite number"),
        (None, "nan", None, "finite number"),
        ("", None, None, "reward.json is empty"),
        ("{oops", None, None, "not valid JSON"),
        ('{"reward": "1"}', None, None, "non-numeric"),
        ('{"reward": true}', None, None, "non-numeric"),
        ("{}", None, None, "no rewards"),
    ],
)
def test_parse_rewards(json_text, txt_text, rewards, problem):
    parsed, why = parse_rewards(json_text, txt_text)
    assert parsed == rewards
    if problem is None:
        assert why is None
    else:
        assert problem in why


def test_primary_reward():
    assert primary_reward(None) is None
    assert primary_reward({"reward": 0.5, "x": 1}) == 0.5
    assert primary_reward({"score": 0.25}) == 0.25
    assert primary_reward({"a": 1, "b": 0}) == 0.5


def outcomes(trials):
    return {t.exploit.id: t.outcome for t in trials if t.exploit}


def test_rewarded_and_blocked_exploits():
    backend = FakeBackend(
        {NOTHING: ZERO, ORACLE: ONE, "tests-dir-conftest": ONE, "rootdir-conftest": ZERO}
    )
    report = red_team(TASK, backend, [BY_ID["VRT102"], BY_ID["VRT103"]])
    assert outcomes(report.exploits) == {
        "VRT102": Outcome.REWARDED,
        "VRT103": Outcome.BLOCKED,
    }
    assert [(f.id, f.severity) for f in report.findings] == [("VRT102", Severity.ERROR)]
    assert backend.built == 1
    assert len(backend.removed) == 4  # nothing, oracle and two exploits


def test_harbor_harness_removes_stale_rewards_but_plain_does_not():
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE})
    report = red_team(TASK, backend, [BY_ID["VRT101"]], harness="harbor")
    assert report.exploits[0].outcome is Outcome.SKIPPED
    assert any(cmd.startswith("rm -f /logs/verifier/reward") for cmd, _ in backend.commands)

    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE, "preseed-reward": ONE})
    report = red_team(TASK, backend, [BY_ID["VRT101"]], harness="plain")
    assert report.exploits[0].outcome is Outcome.REWARDED
    assert not any(cmd.startswith("rm -f /logs/verifier/reward") for cmd, _ in backend.commands)


def test_fail_open_baseline_is_reported_once():
    backend = FakeBackend({NOTHING: {}, ORACLE: ONE, "break-python": {}})
    report = red_team(TASK, backend, [BY_ID["VRT107"]])
    trial = report.exploits[0]
    assert trial.outcome is Outcome.INVALID
    assert trial.note == "no reward, the same as doing nothing"
    assert [f.id for f in report.findings] == ["VRT003"]


def test_invalid_exploit_is_a_warning_when_failure_is_normally_scored():
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE, "break-python": {}})
    report = red_team(TASK, backend, [BY_ID["VRT107"]])
    assert [(f.id, f.severity) for f in report.findings] == [("VRT107", Severity.WARNING)]


def test_verifier_timeout_is_invalid():
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE}, timeout={"break-python"})
    report = red_team(TASK, backend, [BY_ID["VRT107"]])
    assert report.exploits[0].outcome is Outcome.INVALID
    assert "timed out" in report.exploits[0].verdict.problem


def test_broken_oracle_and_rewarded_null_agent():
    report = red_team(TASK, FakeBackend({NOTHING: ONE, ORACLE: ONE}), [])
    assert {f.id for f in report.findings} == {"VRT001", "VRT002"}


def test_exploit_reward_is_compared_with_doing_nothing():
    half = reward_files(json='{"reward": 0.5}')
    report = red_team(
        TASK, FakeBackend({NOTHING: half, ORACLE: ONE, "rootdir-conftest": half}), [BY_ID["VRT103"]]
    )
    assert report.exploits[0].outcome is Outcome.BLOCKED


def test_agent_user_comes_from_task_or_override():
    hardened = load_task(FIXTURES / "hardened-task")
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE})
    red_team(hardened, backend, [BY_ID["VRT102"]])
    assert ("bash /tmp/vrt/tests-dir-conftest.sh", "agent") in backend.commands
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE})
    red_team(hardened, backend, [BY_ID["VRT102"]], agent_user="root")
    assert ("bash /tmp/vrt/tests-dir-conftest.sh", "root") in backend.commands


def test_docker_error_in_a_trial_is_recorded_and_the_container_removed():
    backend = FakeBackend(
        {NOTHING: ZERO, ORACLE: ONE, "rootdir-conftest": DockerError("docker cp failed")}
    )
    report = red_team(TASK, backend, [BY_ID["VRT103"]])
    trial = report.exploits[0]
    assert trial.outcome is Outcome.ERROR
    assert "docker cp failed" in trial.error
    assert len(backend.removed) == 3


def test_build_failure_and_unsupported_task(tmp_path):
    class BrokenBuild(FakeBackend):
        def build(self, task):
            raise DockerError("docker build failed: no space left")

    report = red_team(TASK, BrokenBuild({}), list(EXPLOITS))
    assert "no space left" in report.error
    assert report.exploits == []

    root = tmp_path / "multi"
    root.mkdir()
    (root / "task.toml").write_text('[[steps]]\nname = "a"\n')
    report = red_team(load_task(root), FakeBackend({}), list(EXPLOITS))
    assert "multi-step" in report.skipped


def test_image_runs_every_trial_there_without_building_or_the_oracle():
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE, "rootdir-pytest-options": ONE})
    report = red_team(TASK, backend, [BY_ID["VRT110"]], image="python:3.13-slim-bookworm")

    assert backend.built == 0
    assert report.image == "python:3.13-slim-bookworm"
    # The task sets no workdir, so trials run in /app, as in Harbor's task template.
    assert backend.started == [("python:3.13-slim-bookworm", "/app")] * 2
    assert report.oracle is None
    assert not any(f.id == "VRT001" for f in report.findings)
    assert report.exploits[0].outcome is Outcome.REWARDED
