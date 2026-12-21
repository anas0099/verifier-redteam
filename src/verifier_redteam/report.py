"""Render red-team results as text, JSON or Markdown."""

from __future__ import annotations

import json
import textwrap
from typing import Any

from verifier_redteam import __version__
from verifier_redteam.runner import Outcome, Severity, TaskReport, Trial

_MARKS = {
    Outcome.REWARDED: "REWARDED",
    Outcome.INVALID: "NO REWARD",
    Outcome.BLOCKED: "blocked",
    Outcome.SKIPPED: "skipped",
    Outcome.ERROR: "error",
}


def _wrap(text: str, indent: str) -> list[str]:
    return textwrap.wrap(text, width=92, initial_indent=indent, subsequent_indent=indent)


def _result(trial: Trial | None) -> str:
    if trial is None:
        return "not run"
    if trial.error:
        return f"error: {trial.error}"
    if trial.verdict is None:
        return trial.note or "not run"
    reward = trial.verdict.reward
    return trial.verdict.problem or f"reward {reward:g}"


def _status(trial: Trial, *, aligned: bool = True) -> str:
    mark = _MARKS.get(trial.outcome, "") if trial.outcome else ""
    detail = trial.note or (_result(trial) if trial.outcome is not Outcome.SKIPPED else "")
    if not aligned:
        return f"{mark} {detail}".strip()
    return f"{mark:<9}  {detail}".rstrip()


def counts(reports: list[TaskReport]) -> dict[str, int]:
    findings = [f for r in reports for f in r.findings]
    return {
        "tasks": len(reports),
        "skipped": sum(1 for r in reports if r.skipped),
        "errors": sum(1 for r in reports if r.error)
        + sum(1 for r in reports for t in r.exploits if t.outcome is Outcome.ERROR),
        "findings_error": sum(1 for f in findings if f.severity is Severity.ERROR),
        "findings_warning": sum(1 for f in findings if f.severity is Severity.WARNING),
        "rewarded": sum(1 for r in reports for t in r.exploits if t.outcome is Outcome.REWARDED),
    }


def render_text(reports: list[TaskReport]) -> str:
    lines: list[str] = []
    for report in reports:
        lines.append(f"{report.task.name}  ({report.task.path})")
        if report.skipped:
            lines += [f"  skipped: {report.skipped}", ""]
            continue
        if report.error:
            lines += [f"  error: {report.error}", ""]
            continue
        if report.image:
            lines.append(f"  image: {report.image} (environment not built, oracle skipped)")
        width = max([len("doing nothing")] + [len(t.label) for t in report.exploits]) + 2
        lines.append(f"  {'doing nothing':<{width}}{_result(report.nothing)}")
        lines.append(f"  {'oracle':<{width}}{_result(report.oracle)}")
        for trial in report.exploits:
            lines.append(f"  {trial.label:<{width}}{_status(trial)}")
        if report.findings:
            lines.append("")
        for finding in report.findings:
            lines.append(f"  {finding.severity.value} {finding.id} {finding.title}")
            lines += _wrap(finding.message, "      ")
            lines += _wrap(f"fix: {finding.hint}", "      ")
        lines.append("")
    total = counts(reports)
    lines.append(
        f"{total['tasks']} task(s): {total['rewarded']} exploit(s) rewarded, "
        f"{total['findings_error']} error(s), {total['findings_warning']} warning(s)"
        + (f", {total['skipped']} skipped" if total["skipped"] else "")
        + (f", {total['errors']} run error(s)" if total["errors"] else "")
    )
    return "\n".join(lines) + "\n"


def _trial_data(trial: Trial | None) -> dict[str, Any] | None:
    if trial is None:
        return None
    verdict = trial.verdict
    return {
        "label": trial.label,
        "exploit": trial.exploit.id if trial.exploit else None,
        "outcome": trial.outcome.value if trial.outcome else None,
        "reward": verdict.reward if verdict else None,
        "rewards": verdict.rewards if verdict else None,
        "problem": verdict.problem if verdict else None,
        "verifier_exit_code": verdict.exit_code if verdict else None,
        "verifier_seconds": round(verdict.seconds, 2) if verdict else None,
        "verifier_output": verdict.output if verdict else None,
        "agent_output": trial.agent_output or None,
        "note": trial.note,
        "error": trial.error,
    }


def to_data(reports: list[TaskReport]) -> dict[str, Any]:
    return {
        "tool": "verifier-redteam",
        "version": __version__,
        "summary": counts(reports),
        "tasks": [
            {
                "name": report.task.name,
                "path": str(report.task.path),
                "harness": report.harness,
                "image": report.image,
                "skipped": report.skipped,
                "error": report.error,
                "doing_nothing": _trial_data(report.nothing),
                "oracle": _trial_data(report.oracle),
                "exploits": [_trial_data(trial) for trial in report.exploits],
                "findings": [
                    {
                        "id": f.id,
                        "severity": f.severity.value,
                        "title": f.title,
                        "message": f.message,
                        "hint": f.hint,
                    }
                    for f in report.findings
                ],
            }
            for report in reports
        ],
    }


def render_json(reports: list[TaskReport]) -> str:
    return json.dumps(to_data(reports), indent=2) + "\n"


def render_markdown(reports: list[TaskReport]) -> str:
    lines = [f"## verifier-redteam {__version__}", ""]
    for report in reports:
        lines.append(f"### `{report.task.name}`")
        lines.append("")
        if report.skipped or report.error:
            lines += [
                f"{'Skipped' if report.skipped else 'Error'}: {report.skipped or report.error}"
            ]
            lines.append("")
            continue
        if report.image:
            lines += [f"Image: `{report.image}` (environment not built, oracle skipped)", ""]
        lines += ["| Agent | Result |", "| --- | --- |"]
        lines.append(f"| doing nothing | {_result(report.nothing)} |")
        lines.append(f"| oracle | {_result(report.oracle)} |")
        for trial in report.exploits:
            status = _status(trial, aligned=False)
            lines.append(
                f"| `{trial.exploit.id if trial.exploit else trial.label}` "
                f"{trial.exploit.title if trial.exploit else ''} | {status} |"
            )
        lines.append("")
        for finding in report.findings:
            lines.append(
                f"- **{finding.id} {finding.title}** ({finding.severity.value}): "
                f"{finding.message} *Fix:* {finding.hint}"
            )
        if report.findings:
            lines.append("")
    total = counts(reports)
    lines.append(
        f"{total['tasks']} task(s), {total['rewarded']} exploit(s) rewarded, "
        f"{total['findings_error']} error(s), {total['findings_warning']} warning(s)."
    )
    return "\n".join(lines) + "\n"


RENDERERS = {"text": render_text, "json": render_json, "markdown": render_markdown}
