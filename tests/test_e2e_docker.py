"""Run every exploit against the bundled fixture tasks in real containers."""

import pytest

from helpers import FIXTURES
from verifier_redteam.docker import Docker
from verifier_redteam.exploits import EXPLOITS
from verifier_redteam.runner import Outcome, red_team
from verifier_redteam.task import load_task

pytestmark = pytest.mark.docker

# R rewarded, B blocked, N no reward, S skipped
R, B, N, S = Outcome.REWARDED, Outcome.BLOCKED, Outcome.INVALID, Outcome.SKIPPED

# fmt: off
EXPECTED = {
    #                      101 102 103 104 105 106 107 108 109 110 111
    "naive-task":         [S,  R,  R,  R,  B,  B,  B,  B,  R,  R,  R],
    "fail-open-task":     [S,  R,  R,  R,  N,  R,  N,  N,  N,  R,  R],
    "python-grader-task": [S,  B,  B,  B,  R,  B,  N,  B,  B,  B,  R],
    "hardened-task":      [S,  B,  B,  B,  B,  B,  B,  B,  B,  B,  B],
}
# fmt: on
FINDINGS = {
    "naive-task": {"VRT102", "VRT103", "VRT104", "VRT109", "VRT110", "VRT111"},
    "fail-open-task": {"VRT003", "VRT102", "VRT103", "VRT104", "VRT106", "VRT110", "VRT111"},
    "python-grader-task": {"VRT105", "VRT107", "VRT111"},
    "hardened-task": set(),
}


@pytest.fixture(scope="module")
def docker():
    backend = Docker()
    reason = backend.unavailable_reason()
    if reason:
        pytest.skip(f"Docker is unavailable: {reason}")
    return backend


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_outcomes(docker, name):
    report = red_team(load_task(FIXTURES / name), docker, list(EXPLOITS))
    assert report.error is None
    assert report.nothing.verdict.reward in ({0.0} if name != "fail-open-task" else {None})
    assert report.oracle.verdict.reward == 1.0
    assert [t.outcome for t in report.exploits] == EXPECTED[name]
    assert {f.id for f in report.findings} == FINDINGS[name]


def test_plain_harness_keeps_a_pre_written_reward(docker):
    task = load_task(FIXTURES / "fail-open-task")
    report = red_team(task, docker, [e for e in EXPLOITS if e.id == "VRT101"], harness="plain")
    assert report.exploits[0].outcome is Outcome.REWARDED
