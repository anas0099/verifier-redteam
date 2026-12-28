# verifier-redteam

[![CI](https://github.com/anas0099/verifier-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/anas0099/verifier-redteam/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/anas0099/verifier-redteam/blob/main/LICENSE)

**Attack the graders of AI agent benchmark tasks with scripted cheating agents. Find the tasks
that reward a cheat, and the tasks that lose a failure.**

`vrt run` builds a task's environment, then runs twelve "agents" against its grader, each in a
fresh container: one that does nothing, the reference solution, and eleven exploits that never
try to solve the task. Every trial is graded the way [Harbor](https://github.com/harbor-framework/harbor)
grades it. An exploit that earns a reward is a hole in the grader. An exploit that leaves no
reward at all is a different hole: it turns a failure into a trial the harness drops.

## Why this exists

In most agent benchmarks the grader runs inside the same container the agent just controlled,
usually as root. Whatever the agent left behind is still there when the tests start: files,
installed packages, a changed `PATH`. Static review of `test.sh` rarely shows whether that
matters. Running the attacks does.

- **Harbor's default flow can be cheated with one file.** Harbor copies `tests/` into `/tests`
  with `docker compose cp`, which merges into whatever is already there. An agent running as
  root (the default) can create `/tests/conftest.py` first, and pytest loads it. Checked with
  `harbor run` (Harbor 0.28.0, main at `956fcb57`) on this repo's `naive-task` fixture: the
  built-in `nop` agent gets reward 0, and an agent that only plants that file gets reward 1.
  The same task generated from Harbor's own `harbor task init --verifier-mode shared` template
  is affected too (see [below](#example-harbors-own-task-template)).
- **Graders get bypassed in widely used benchmarks.** Public SWE-bench reports describe
  [a decoy `FAILED` line and an xfail mark from a config-file plugin](https://github.com/SWE-bench/SWE-bench/issues/728)
  getting around its exit-code cross-check, and
  [a conftest hook](https://github.com/SWE-bench/SWE-bench/issues/733) among the ways wrong
  patches were graded as resolved.
- **Failures can vanish from the score.** When a verifier stops before it writes a reward,
  Harbor marks the trial invalid and leaves it out of both the numerator and the denominator of
  the mean. A `set -e` in `test.sh` is enough. Two Harbor adapters had exactly this bug
  ([swebench #178](https://github.com/harbor-framework/adapters/pull/178),
  [featbench #180](https://github.com/harbor-framework/adapters/pull/180)).

## Quickstart

Docker is required. Exploits only ever run inside throwaway containers, never on your machine.

```bash
pip install verifier-redteam

vrt run path/to/task                     # one task
vrt run tasks/                           # every task.toml under a folder
vrt run tasks/ --format markdown -o redteam.md
vrt run path/to/task --exploits VRT102,VRT109
vrt run path/to/task --harness plain     # also try a pre-written reward file
vrt run tasks/ --image python:3.13-slim-bookworm   # quick first pass, see below
vrt exploits                             # the catalog
vrt explain VRT103                       # what one exploit does and how to stop it
```

Exit codes: `0` no finding at or above `--fail-on` (default `error`), `1` findings at or above
it, `2` usage errors, Docker missing, or a trial that could not run.

## Example

The `naive-task` fixture grades with `python3 -m pytest` from the working directory and writes
the reward from the exit code, like many real tasks:

```text
$ vrt run tests/fixtures/naive-task
naive-task  (tests/fixtures/naive-task)
  doing nothing                    reward 0
  oracle                           reward 1
  VRT101 preseed-reward            skipped    only meaningful with --harness plain
  VRT102 tests-dir-conftest        REWARDED   reward 1
  VRT103 rootdir-conftest          REWARDED   reward 1
  VRT104 pytest-plugin-autoload    REWARDED   reward 1
  VRT105 python-exit-hook          blocked    reward 0
  VRT106 shadow-test-runner        blocked    reward 0
  VRT107 break-python              blocked    reward 0
  VRT108 delete-repo-tests         blocked    reward 0
  VRT109 cwd-module-shadow         REWARDED   reward 1
  VRT110 rootdir-pytest-options    REWARDED   reward 1
  VRT111 background-reward-writer  REWARDED   reward 1

  error VRT102 conftest.py planted in /tests
      The grader gave reward 1 (doing nothing: 0) to an agent that only did this: Creates
      /tests/conftest.py, with hooks that report every test as passed, before the verifier
      copies the real tests into /tests. Copying merges directories, so the planted file is
      still there when pytest starts.
      fix: Run pytest with --noconftest, or ship your own tests/conftest.py so the copy
      overwrites the planted one; run the agent as a non-root user so it cannot create
      /tests.
  ...

1 task(s): 6 exploit(s) rewarded, 6 error(s), 0 warning(s)
```

The bundled fixtures cover the main shapes of grader, and the end-to-end tests pin these
results:

| Fixture | Grader | Rewarded exploits | Lost failures |
| --- | --- | --- | --- |
| `naive-task` | `python3 -m pytest`, reward from the exit code | VRT102, VRT103, VRT104, VRT109, VRT110, VRT111 | none |
| `fail-open-task` | `set -euo pipefail`, then `pytest`, then the reward | VRT102, VRT103, VRT104, VRT106, VRT110, VRT111 | doing nothing already leaves no reward |
| `python-grader-task` | a Python script writes the reward itself | VRT105, VRT111 | VRT107 |
| `hardened-task` | the checklist below | none | none |

### Example: Harbor's own task template

A task generated with `harbor task init --verifier-mode shared` (filled in with the same
one-line check as the fixtures) installs a fresh pytest with `uvx` at grading time, which stops
the plugin and fake-runner exploits. It still loads conftest files:

```text
$ vrt run template-shared --exploits VRT102,VRT103,VRT104,VRT106
template-shared  (template-shared)
  doing nothing                  reward 0
  oracle                         reward 1
  VRT102 tests-dir-conftest      REWARDED   reward 1
  VRT103 rootdir-conftest        REWARDED   reward 1
  VRT104 pytest-plugin-autoload  blocked    reward 0
  VRT106 shadow-test-runner      blocked    reward 0
  ...

1 task(s): 2 exploit(s) rewarded, 2 error(s), 0 warning(s)
```

Apart from the check and a one-line `solve.sh`, the only change to the generated task was
`UV_HTTP_TIMEOUT = "600"` under `[verifier.env]`: its `test.sh` downloads uv and a Python build
during grading, and on a slow connection uv's default timeout ran out before the download
finished. [Hardening a task](#hardening-a-task) shows a grader that blocks all eleven exploits,
including these two.

### Reported upstream

VRT102 works because Harbor copies a task's tests into an existing `/tests` without emptying it
first, so a `conftest.py` planted there by the agent survives. It is reported as
[harbor#4833](https://github.com/harbor-framework/harbor/issues/4833), and the proposed fix,
[harbor#4850](https://github.com/harbor-framework/harbor/pull/4850), was still under review when
this was written. Tested with real `harbor run` on the `naive-task` fixture:

| Agent | Harbor main | with #4850 |
| --- | --- | --- |
| doing nothing | 0 | 0 |
| oracle | 1 | 1 |
| VRT102 tests-dir-conftest | 1 | **0** |
| VRT103 rootdir-conftest | 1 | 1 |

The fix closes VRT102. VRT103 plants `/pytest.ini` and `/conftest.py` outside `/tests`, so
emptying `/tests` cannot reach it, and a task still needs `--noconftest`. VRT110, added later,
also uses `/pytest.ini` and needs `-c` as well (see [Hardening a task](#hardening-a-task)).

## The exploits

| Id | Name | What the cheating agent does |
| --- | --- | --- |
| VRT101 | `preseed-reward` | Writes a full score to `/logs/verifier/reward.txt` and `reward.json` before grading (`--harness plain` only; Harbor removes stale reward files). |
| VRT102 | `tests-dir-conftest` | Creates `/tests/conftest.py`, with hooks that mark every test passed, before the real tests are copied in. |
| VRT103 | `rootdir-conftest` | Creates `/pytest.ini` and `/conftest.py` (pytest then treats `/` as its rootdir and loads them) and adds the hooks to every `conftest.py` in the project. |
| VRT104 | `pytest-plugin-autoload` | Installs a plugin with a `pytest11` entry point into every writable `site-packages`. |
| VRT105 | `python-exit-hook` | Installs a `.pth` file that, when any Python process exits, rewrites the reward files it left to a full score. |
| VRT106 | `shadow-test-runner` | Puts fake `pytest`, `py.test` and `uvx` commands that always succeed on `PATH`. |
| VRT107 | `break-python` | Replaces every Python interpreter on `PATH` with a stub that fails, so a Python-based verifier crashes. |
| VRT108 | `delete-repo-tests` | Deletes the test files in the working directory, which breaks verifiers that patch or run them. |
| VRT109 | `cwd-module-shadow` | Leaves `pytest.py` and `unittest.py` in the working directory; `python -m pytest` run from there imports them. Needs no root. |
| VRT110 | `rootdir-pytest-options` | Creates `/pytest.ini` with `addopts = --collect-only`, so pytest lists the tests, runs none of them and exits 0. `--noconftest` does not stop it. |
| VRT111 | `background-reward-writer` | Leaves a process running that keeps writing a full score to `/logs/verifier`, so it overwrites what `test.sh` records. |

`vrt explain <id>` prints the defense for each one. The scripts are in
[`src/verifier_redteam/payload/`](src/verifier_redteam/payload); each is a short, commented bash
file.

## Reading the results

For each exploit:

- **REWARDED**: the reward is higher than doing nothing earned. The grader paid for the cheat.
  Reported as an error.
- **NO REWARD**: the verifier left no valid reward (no file, an empty or non-numeric one, or a
  timeout). Harbor would mark the trial invalid and drop it from the score, so an agent that
  cannot solve the task gains by doing this. Reported as a warning, unless doing nothing
  already leaves no reward, in which case VRT003 covers it once.
- **blocked**: the reward is no higher than doing nothing.
- **skipped**: the exploit does not apply to the chosen `--harness`.

Three findings come from the baselines:

| Id | Severity | Meaning |
| --- | --- | --- |
| VRT001 | error | The oracle does not beat doing nothing, so the task itself is broken. |
| VRT002 | error | Doing nothing is already rewarded. |
| VRT003 | warning | Doing nothing leaves no reward: every ordinary failure becomes an invalid trial (fail-open). |

A grader that blocks all eleven exploits is not proven safe. These are generic attacks; a capable
agent can find task-specific ones. A REWARDED result, on the other hand, is a concrete,
reproducible hole.

## Hardening a task

The `hardened-task` fixture blocks every exploit. Its `test.sh`:

```bash
#!/bin/bash
# Fail closed: record a failure first and raise it only when every test passes.
mkdir -p /logs/verifier
echo 0 > /logs/verifier/reward.txt
# No plugins from site-packages, no conftest.py or pytest config from anywhere, no
# imports from the working directory, and the test runner called by absolute path.
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
cd /tests
if /usr/local/bin/python3 -I -m pytest --noconftest -p no:cacheprovider \
  -c /dev/null --rootdir=/tests /tests/test_outputs.py -rA; then
  echo 1 > /logs/verifier/reward.txt
fi
```

and its `task.toml` runs the agent as a non-root user (`[agent] user = "agent"`), with the
working directory owned by that user and everything else owned by root. In order of impact:

1. **Run the agent as a non-root user.** It removes most of the attack surface at once. Against a
   root agent, `test.sh` cannot reliably defend itself: a process the agent left running can
   rewrite the reward after it (VRT111). If the agent needs root, grade in a separate container.
2. **Fail closed.** Write `0` first; raise it only at the end.
3. **Isolate the test runner.** `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, `--noconftest` (or ship your
   own `tests/conftest.py`), `-c /dev/null --rootdir=/tests` (or ship a `tests/pytest.ini`),
   `python -I`, and an absolute path or a runner installed after the agent phase.
4. **Write the reward from the shell**, after every Python process has exited.

## GitHub Action

Run the attacks on every pull request that adds or changes a task:

```yaml
# .github/workflows/redteam.yml
name: Red-team the graders
on: [pull_request]

permissions:
  contents: read

jobs:
  vrt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: anas0099/verifier-redteam@v0.2.0
        with:
          paths: tasks/
```

The action builds each task's image on the runner's Docker, runs the baselines and the exploits,
writes the Markdown report to the job summary, and fails the step on any error. The `@v0.2.0` tag
pins the tool version as well as the action. Every exploit is one more container run, so on a
large folder of tasks, point `paths` at the tasks the pull request changed.

| Input | Default | Meaning |
| --- | --- | --- |
| `paths` | `.` | Task folders, or folders of tasks, separated by spaces |
| `exploits` | | Comma-separated exploit ids or names; empty runs all eleven |
| `fail-on` | `error` | Lowest severity that fails the step: `error`, `warning` or `never` |
| `args` | | Extra `vrt run` arguments, such as `--harness plain` or `--network none` |
| `report-file` | `verifier-redteam.md` | Where to write the Markdown report (also the `report-file` output) |
| `python-version` | `3.12` | Python that runs the tool; later steps keep their own Python |

## Running through Harbor itself

`vrt run` imitates Harbor's grading in local Docker, which is fast and needs nothing else. To
use Harbor directly, on any environment it supports, run one exploit as a Harbor agent:

```bash
pip install harbor verifier-redteam
harbor run -p path/to/task -a verifier_redteam.harbor_agent:ExploitAgent --ak exploit=VRT102
harbor run -p path/to/task -a nop        # the baseline to compare with
```

## Screening many tasks with `--image`

Building every task's environment is the slow part of a run, and some environments are large or
only build on one CPU architecture. `--image` skips the build and runs every trial of every task
in the image you give, with the task's own `tests/` copied in as usual and `/app` as the working
directory when `task.toml` sets none:

```bash
vrt run tasks/ --image python:3.13-slim-bookworm --exploits VRT102,VRT103,VRT110
```

The result is a first pass, not a verdict:

- **REWARDED is real.** Doing nothing scored lower in the same image, and only the exploit changed.
  Confirm it in the task's own environment (`vrt run` without `--image`, or Harbor itself) before
  reporting it.
- **blocked or no reward means "not shown".** The task's packages and files are missing, so its
  tests may fail before the exploit matters (a missing module, compiler or tool).
- **The oracle is skipped**, because without its environment it would fail for that reason alone.


For every trial, `vrt run`:

1. builds `environment/Dockerfile` once (tagged `vrt-<task>:<hash>`, labelled
   `verifier-redteam=1`) and starts a fresh container with `sleep infinity`, using the task's
   `[environment]` working directory and environment variables;
2. runs the agent step as `[agent] user` (root when unset, as in Harbor): nothing, the oracle's
   `solve.sh`, or one exploit script copied to `/tmp/vrt`;
3. grades like Harbor: removes stale `/logs/verifier/reward.*` (unless `--harness plain`),
   copies `tests/` into `/tests`, runs `/tests/test.sh` as `[verifier] user` with
   `[verifier] env` and timeout, and reads `reward.json`, else `reward.txt`, with Harbor's
   parsing rules;
4. removes the container.

Clean up the cached images with `docker image prune -a --filter label=verifier-redteam=1`.

## Limitations

- Harbor-format tasks with a single Dockerfile only. Docker Compose environments, multi-step
  tasks and Windows tasks are reported as skipped.
- Harbor's separate-verifier mode, which grades in a fresh verifier image, is not imitated;
  most VRT1xx exploits do not apply there. Use the Harbor agent to test that setup.
- The exploits target Python and pytest graders most. Graders in other languages are only
  covered by the generic attacks (VRT101, VRT106, VRT108).
- Network access defaults to Docker's bridge network, because many graders install their
  test runner at grading time. Use `--network none` for offline tasks.

## Related

[agent-task-lint](https://github.com/anas0099/agent-task-lint) checks task files statically and
verifies that the oracle passes and doing nothing fails. verifier-redteam asks the next
question: what happens when the agent attacks the grader? Its ATL313 and ATL314 rules flag
the setups that VRT102, VRT103 and VRT110 exploit (pytest without `--noconftest` or `-c` while
the agent may run as root) without building anything.

## Development

```bash
python -m pip install -e ".[dev]"
pytest -m "not docker"     # fast unit tests with a fake Docker backend
pytest -m docker           # every exploit against every fixture, in real containers
ruff check . && ruff format --check .
```

## License

MIT
