import json

import pytest

from helpers import FIXTURES, NOTHING, ORACLE, FakeBackend, reward_files
from verifier_redteam import cli
from verifier_redteam.cli import main, run_command

ZERO = reward_files(txt="0")
ONE = reward_files(txt="1")


def args(*argv):
    return cli._parser().parse_args(["run", *argv])


def test_exploits_and_explain(capsys):
    assert main(["exploits"]) == 0
    listed = capsys.readouterr().out
    assert "VRT102" in listed
    assert "--harness plain only" in listed
    assert main(["explain", "vrt109"]) == 0
    assert "python -I" in capsys.readouterr().out
    assert main(["explain", "nope"]) == 2


def test_run_text_report_and_exit_code(capsys):
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE, "rootdir-conftest": ONE})
    code = run_command(args("-q", "--exploits", "VRT103", str(FIXTURES / "naive-task")), backend)
    out = capsys.readouterr().out
    assert code == 1
    assert "REWARDED" in out
    assert "error VRT103" in out
    assert "1 exploit(s) rewarded" in out


def test_fail_on_controls_exit_code(capsys):
    backend = FakeBackend({NOTHING: {}, ORACLE: ONE})
    path = str(FIXTURES / "naive-task")
    assert run_command(args("-q", "--exploits", "VRT103", path), backend) == 0
    backend = FakeBackend({NOTHING: {}, ORACLE: ONE})
    assert (
        run_command(args("-q", "--exploits", "VRT103", "--fail-on", "warning", path), backend) == 1
    )
    backend = FakeBackend({NOTHING: ONE, ORACLE: ONE})
    assert run_command(args("-q", "--exploits", "VRT103", "--fail-on", "never", path), backend) == 0


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_formats_and_output_file(tmp_path, fmt):
    out = tmp_path / f"report.{fmt}"
    backend = FakeBackend({NOTHING: ZERO, ORACLE: ONE, "tests-dir-conftest": ONE})
    code = run_command(
        args(
            "-q",
            "--format",
            fmt,
            "-o",
            str(out),
            "--exploits",
            "VRT102,VRT101",
            str(FIXTURES / "naive-task"),
        ),
        backend,
    )
    assert code == 1
    text = out.read_text()
    if fmt == "json":
        data = json.loads(text)
        task = data["tasks"][0]
        assert data["summary"]["rewarded"] == 1
        assert [e["outcome"] for e in task["exploits"]] == ["rewarded", "skipped"]
        assert task["findings"][0]["id"] == "VRT102"
    else:
        assert "| `VRT102` conftest.py planted in /tests | REWARDED reward 1 |" in text
        assert "| `VRT101` Pre-written reward file | skipped only meaningful" in text
        assert "**VRT102" in text


def test_usage_errors(tmp_path, capsys):
    assert run_command(args("--exploits", "VRT999", str(tmp_path)), FakeBackend({})) == 2
    assert run_command(args(str(tmp_path)), FakeBackend({})) == 2
    assert "no task.toml" in capsys.readouterr().err


def test_skipped_task_is_not_an_error(tmp_path, capsys):
    root = tmp_path / "multi"
    root.mkdir()
    (root / "task.toml").write_text('[[steps]]\nname = "a"\n')
    assert run_command(args("-q", str(root)), FakeBackend({})) == 0
    assert "skipped: multi-step" in capsys.readouterr().out


def test_image_option_is_reported(capsys):
    backend = FakeBackend({NOTHING: ZERO, "rootdir-pytest-options": ONE})
    path = str(FIXTURES / "naive-task")
    code = run_command(
        args("-q", "--image", "python:3.13-slim", "--exploits", "VRT110", path), backend
    )
    out = capsys.readouterr().out
    assert code == 1
    assert backend.built == 0
    assert "image: python:3.13-slim (environment not built, oracle skipped)" in out
    assert "oracle" in out and "not run" in out

    run_command(
        args("-q", "--image", "python:3.13-slim", "--format", "json", "--exploits", "VRT110", path),
        backend,
    )
    assert json.loads(capsys.readouterr().out)["tasks"][0]["image"] == "python:3.13-slim"
