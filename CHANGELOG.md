# Changelog

## Unreleased

- New exploit VRT111 `background-reward-writer`: a process the agent leaves running keeps writing
  a full score while the verifier works in the same container. No change to `test.sh` reliably
  stops it when the agent is root; a non-root agent or a separate verifier container does.
- `vrt run --image IMAGE` runs every trial in the given image instead of building each task's
  environment, for a quick first pass over many tasks. The oracle is skipped, the working
  directory defaults to `/app`, and reports name the image.

## 0.2.0 (2026-12-18)

- New exploit VRT110 `rootdir-pytest-options`: a planted `/pytest.ini` with
  `addopts = --collect-only` makes pytest list the tests, run none and exit 0. `--noconftest` and
  `--rootdir=/tests` do not stop it; `-c /dev/null` or a shipped `tests/pytest.ini` does.
- The `hardened-task` fixture and the hardening checklist now pass `-c /dev/null`.
- README: the Harbor bug found with VRT102
  ([harbor#4833](https://github.com/harbor-framework/harbor/issues/4833)) and `harbor run` results
  for its proposed fix ([harbor#4850](https://github.com/harbor-framework/harbor/pull/4850)), and
  links to agent-task-lint ATL313 and ATL314, which flag the same setups statically.

## 0.1.0 (2026-12-14)

First release.

- `vrt run` red-teams Harbor-format tasks in local Docker: doing nothing, the oracle, and nine
  exploits, each in a fresh container, graded the way Harbor grades.
- Exploits VRT101 to VRT109: pre-written rewards, conftest.py in `/tests` and outside it, an
  auto-loading pytest plugin, a Python exit hook that rewrites rewards, fake test runners on
  `PATH`, a sabotaged interpreter, deleted project tests, and a fake test-runner module in the
  working directory.
- Baseline findings VRT001 to VRT003, including fail-open graders that leave no reward when an
  attempt fails.
- Text, JSON and Markdown reports; `--fail-on` for CI.
- `verifier_redteam.harbor_agent:ExploitAgent` runs one exploit through Harbor itself.
- A GitHub Action (`uses: anas0099/verifier-redteam@v0.1.0`) that red-teams tasks on pull
  requests and writes the report to the job summary.
