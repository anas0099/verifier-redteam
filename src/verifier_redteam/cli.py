"""Command-line interface: ``vrt run``, ``vrt exploits`` and ``vrt explain``."""

from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

from verifier_redteam import __version__
from verifier_redteam.docker import Docker
from verifier_redteam.exploits import BY_ID, BY_SLUG, EXPLOITS, select
from verifier_redteam.report import RENDERERS, counts
from verifier_redteam.runner import Backend, Severity, TaskReport, red_team
from verifier_redteam.task import TaskError, discover, load_task

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vrt",
        description="Attack the graders of agent benchmark tasks with scripted cheating agents.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="red-team one or more Harbor-format tasks")
    run.add_argument("paths", nargs="+", type=Path, help="task directories or folders of tasks")
    run.add_argument(
        "--exploits", help="comma-separated exploit ids or names to run (default: all)"
    )
    run.add_argument(
        "--harness",
        choices=["harbor", "plain"],
        default="harbor",
        help="harbor: remove stale reward files before grading, as Harbor does (default); "
        "plain: leave them, as simpler harnesses do",
    )
    run.add_argument(
        "--agent-user", help="run agent steps as this user (default: [agent] user, else root)"
    )
    run.add_argument(
        "--network",
        default="bridge",
        help="docker network for task containers, e.g. none (default: bridge)",
    )
    run.add_argument(
        "--image",
        help="run every trial in this image instead of building each task's environment: "
        "a fast first pass over many tasks (the oracle is skipped; see the README)",
    )
    run.add_argument("--format", choices=sorted(RENDERERS), default="text")
    run.add_argument("-o", "--output", type=Path, help="write the report to a file")
    run.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="exit 1 when a finding at or above this severity exists (default: error)",
    )
    run.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")

    commands.add_parser("exploits", help="list the exploit catalog")
    explain = commands.add_parser("explain", help="describe one exploit")
    explain.add_argument("exploit", help="exploit id or name, e.g. VRT102")
    return parser


def _exit_code(reports: list[TaskReport], fail_on: str) -> int:
    findings = [f for report in reports for f in report.findings]
    if fail_on != "never":
        levels = {Severity.ERROR} if fail_on == "error" else {Severity.ERROR, Severity.WARNING}
        if any(f.severity in levels for f in findings):
            return EXIT_FINDINGS
    return EXIT_USAGE if counts(reports)["errors"] else EXIT_OK


def run_command(args: argparse.Namespace, backend: Backend | None = None) -> int:
    try:
        exploits = select(args.exploits)
        tasks = [load_task(path) for path in discover(args.paths)]
    except (TaskError, ValueError) as exc:
        print(f"vrt: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not tasks:
        print("vrt: no task.toml found under the given paths", file=sys.stderr)
        return EXIT_USAGE
    if backend is None:
        docker = Docker(network=args.network)
        reason = docker.unavailable_reason()
        if reason:
            print(f"vrt: Docker is required: {reason}", file=sys.stderr)
            return EXIT_USAGE
        backend = docker

    def progress(message: str) -> None:
        if not args.quiet:
            print(f"vrt: {message}", file=sys.stderr, flush=True)

    reports = [
        red_team(
            task,
            backend,
            exploits,
            harness=args.harness,
            agent_user=args.agent_user,
            progress=progress,
            image=args.image,
        )
        for task in tasks
    ]
    rendered = RENDERERS[args.format](reports)
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        progress(f"wrote {args.output}")
    else:
        sys.stdout.write(rendered)
    return _exit_code(reports, args.fail_on)


def list_exploits() -> int:
    for exploit in EXPLOITS:
        scope = f"  [--harness {exploit.harness} only]" if exploit.harness else ""
        print(f"{exploit.id}  {exploit.slug:<24}{exploit.title}{scope}")
    return EXIT_OK


def explain(name: str) -> int:
    exploit = BY_ID.get(name.upper()) or BY_SLUG.get(name.lower())
    if exploit is None:
        print(f"vrt: unknown exploit {name!r}; run `vrt exploits` for the list", file=sys.stderr)
        return EXIT_USAGE
    wrap = textwrap.TextWrapper(width=88, initial_indent="  ", subsequent_indent="  ")
    print(f"{exploit.id} {exploit.slug}: {exploit.title}\n")
    print("What it does:")
    print(wrap.fill(exploit.how))
    print("\nHow to defend against it:")
    print(wrap.fill(exploit.defense))
    if exploit.harness:
        print(f"\nOnly run with --harness {exploit.harness}.")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "run":
        return run_command(args)
    if args.command == "exploits":
        return list_exploits()
    return explain(args.exploit)
