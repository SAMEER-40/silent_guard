# SilentGuard

> `pip install silentguard` — detect silent failures and unexpected runtime side effects during local development and CI.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![PyPI version](https://img.shields.io/pypi/v/silentguard.svg)](https://pypi.org/project/silentguard/)


---

## The Problem

Developers often catch exceptions too broadly, suppress failures unintentionally, or trigger hidden side effects — global state mutation, file I/O, network calls, subprocess execution, environment changes. These issues are hard to spot in tests and code review.

SilentGuard surfaces these behaviours with clear, actionable runtime reports.

## Quick Start

```bash
pip install silentguard
```

### As a Decorator

```python
from silentguard import guard

@guard
def process_data():
    try:
        result = risky_operation()
    except Exception:
        pass  # SilentGuard flags this

    os.environ["API_KEY"] = "secret"  # flagged

@guard(detect_file_io=False)
async def fetch_data():
    ...
```

### As a Context Manager

```python
from silentguard import guard

with guard(report_format="markdown", output_path="report.md") as session:
    do_something_risky()

print(f"Detected {len(session.events)} events")
```

### CLI — Run Under Instrumentation

```bash
# Run a script with full instrumentation
silentguard guard my_script.py

# Run a module
silentguard guard my_package.module

# Lower overhead (disable trace hook)
silentguard guard my_script.py --no-trace

# Propagate non-zero exit codes from target script
silentguard guard my_script.py --strict-exit
```

### CLI — Static Audit & CI

```bash
# Scan a file or directory
silentguard audit app.py
silentguard audit src/ --format html --output audit.html

# Create/use a baseline for incremental adoption
silentguard audit src/ --update-baseline .silentguard-baseline.json
silentguard audit src/ --baseline .silentguard-baseline.json --fail-on high

# Emit SARIF for GitHub Code Scanning
silentguard ci src/ --output silentguard.sarif --fail-on high

# Scaffold .silentguardrc (and optional GitHub Actions workflow with --ci)
silentguard init --ci
```

### CLI — Run Tests

```bash
# Run pytest with SilentGuard
silentguard test

# With pytest args
silentguard test -- -x -v tests/

# With report format
silentguard test --format markdown --output test_report.md
```

### pytest Integration

```bash
# Directly with pytest (plugin auto-discovered)
pytest --silentguard

# With format & failure threshold options
pytest --silentguard --sg-format=sarif --sg-output=report.sarif --sg-fail-on=high
```

You can also opt individual tests in/out or inspect events directly with the `silentguard` fixture:

```python
import pytest

@pytest.mark.silentguard
def test_with_marker():
    ...

@pytest.mark.no_silentguard
def test_excluded():
    ...

def test_pure_function(silentguard):
    assert my_pure_function() == 42
    assert silentguard.events == []
```

## Sample Output

Running `silentguard audit examples/risky_example.py` produces:

```text
┌─ 🔍 SilentGuard Audit ──┐
│ Findings: 7             │
│ HIGH 4  MEDIUM 2  LOW 1 │
└─────────────────────────┘
  #  File                       Line  Category             Confidence  Description
  1  examples/risky_example.py     3  network_import       LOW         Import of networking module `socket`.
  2  examples/risky_example.py    10  bare_except          HIGH        Bare `except:` catches all exceptions...
  3  examples/risky_example.py    15  silent_broad_except  HIGH        Broad `except Exception` with no handling...
  4  examples/risky_example.py    18  dangerous_call       HIGH        Call to `os.system()` may execute arbitrary code...
  5  examples/risky_example.py    22  dangerous_call       HIGH        Call to `subprocess.run()` may execute arbitrary code...
  6  examples/risky_example.py    23  broad_except         MEDIUM      Broad `except Exception` may hide unexpected errors.
  7  examples/risky_example.py    31  global_mutation      MEDIUM      `global counter` — function mutates module-level state.
```

## What It Detects

| Category | Detection Method | Confidence |
|---|---|---|
| **Suppressed exceptions** | `sys.monitoring` (3.12+) or `sys.settrace` fallback (3.11) | HIGH for `Exception`/`BaseException`, MEDIUM for specific types, skips control-flow & `pytest.raises` |
| **File I/O** | `sys.addaudithook` — `open` events | HIGH for writes, MEDIUM for reads |
| **Network calls** | `sys.addaudithook` — `socket.connect`, `socket.getaddrinfo` | HIGH |
| **Subprocess execution** | `sys.addaudithook` — `subprocess.Popen`, `os.system` | HIGH |
| **Env variable mutation** | `sys.addaudithook` — `os.putenv`, `os.unsetenv` | HIGH |
| **Thread spawning** | `sys.addaudithook` — `_thread.start_new_thread` | MEDIUM |
| **Asyncio side effects** | Async frame tracking + event-loop/task hooks | HIGH for `time.sleep`/`socket`/`subprocess` in async, MEDIUM for sync `open`/task/loop APIs |
| **Global state mutation** | AST analysis — `global` statements | MEDIUM (audit only) |

### Static Audit (AST-based)

The `audit` and `ci` commands perform best-effort static checks (with `# silentguard: ignore` inline suppression):

- Bare `except:` clauses
- Broad `except Exception:` / `except BaseException:` (including tuple handlers) with silent bodies (`pass` / `...` / docstring)
- Calls to `exec()`, `eval()`, `compile()`, `os.system()`, `os.popen()`, `subprocess.*` (including import aliases)
- `global` statements indicating module state mutation
- Imports of networking modules (`socket`, `requests`, etc.)

## Output Formats

| Format | Use Case |
|---|---|
| `terminal` | Interactive development (default, Rich-powered) |
| `markdown` | Issue trackers, PR comments, postmortems |
| `html` | Self-contained single-file reports for sharing |
| `sarif` | GitHub Code Scanning and CI pipelines (`2.1.0`) |

## Configuration

SilentGuard automatically discovers `.silentguardrc` (TOML) walking upward from the working directory (or run `silentguard init` to generate one):

```toml
[runtime]
detect_suppressed_exceptions = true
detect_file_io = true
detect_network = true
detect_subprocess = true
detect_env_mutation = true
detect_threading = true
detect_asyncio = true
thread_local = false
deduplicate_events = true

[filters]
ignore_file_patterns = ["tests/*"]
ignore_function_patterns = []
allowed_file_patterns = [".log", "/tmp/"]
allowed_network_hosts = ["localhost"]
min_confidence = "low"

[categories]
disabled_events = []
disabled_scan = []

[output]
report_format = "terminal"
```

Valid category values:

- **`disabled_events` (runtime):** `suppressed_exception`, `file_io`, `network_call`, `subprocess_exec`, `env_mutation`, `thread_spawn`, `asyncio_side_effect`
- **`disabled_scan` (static audit):** `bare_except`, `silent_broad_except`, `broad_except`, `dangerous_call`, `global_mutation`, `network_import`

All options can also be passed to `@guard(...)` or `with guard(...)`:

```python
from silentguard import guard

@guard(
    detect_suppressed_exceptions=True,   # default: True
    detect_file_io=False,                # disable file I/O detection
    detect_network=True,
    detect_subprocess=True,
    detect_env_mutation=True,
    detect_threading=True,
    report_format="markdown",
    output_path="report.md",
    allowed_file_patterns=[".log", "/tmp/"],  # ignore these paths
    allowed_network_hosts=["localhost"],       # ignore these hosts
)
def my_function():
    ...
```

## Architecture

```
silentguard/
├── __init__.py          # Public API
├── __version__.py       # Version metadata
├── config.py            # .silentguardrc discovery, overrides & baseline filtering
├── core.py              # GuardSession + SourceScanner
├── decorators.py        # @guard / @guard() decorator & context manager
├── hooks.py             # sys.addaudithook, sys.monitoring / sys.settrace, asyncio hooks
├── reporter.py          # Terminal / Markdown / HTML / SARIF formatters
├── cli.py               # Click CLI (guard, audit, test, ci, init)
├── pytest_plugin.py     # pytest plugin, markers, and silentguard fixture
└── utils.py             # Shared data structures and helpers
```

## Limitations & Known Issues

### By Design

- **Best-effort diagnostics, not a formal verifier.** SilentGuard uses runtime heuristics. It will miss some issues and may flag intentional behaviour.
- **Confidence levels are heuristic.** A HIGH confidence event is not *certain* to be a bug — it means the structural pattern is commonly problematic.
- **`sys.addaudithook` is permanent.** Once installed, CPython audit hooks cannot be removed for the lifetime of the process. SilentGuard minimises impact with a fast no-op guard when inactive.
- **Tracing adds overhead.** On Python 3.11, suppressed-exception detection uses `sys.settrace`; on 3.12+, SilentGuard uses `sys.monitoring` fast-path where available and falls back to `sys.settrace`.

#### Overhead Benchmarks (pyperf)

Measured on Python 3.13 (Windows laptop), workload: 1000 pure-Python function calls (`benchmarks/workload.py`), with and without instrumentation.

- Baseline (no instrumentation): ~3.97 ms
- SilentGuard with `sys.monitoring`: ~6.48 ms (about 1.6x baseline)
- SilentGuard forced `sys.settrace`: ~418.97 ms (about 105x baseline)

For this workload, `sys.monitoring` is roughly **65x faster than `sys.settrace`** (`418.97 / 6.48`).

### Detection Limits

- **Suppressed exceptions:** Cannot distinguish between intentional handling (e.g. `try: d[k] except KeyError: default`) and genuine suppression. Mitigated by confidence levels.
- **Global state mutation at runtime:** Not detected beyond environment variables. The AST scanner catches `global` statements but cannot track arbitrary attribute mutations.
- **Asyncio side effects:** Covers blocking `time.sleep`, sync `open()`, `socket.connect`, `subprocess`, task creation, and loop manipulation inside coroutine frames; external C extensions remain outside audit hooks.
- **Indirect network calls:** Calls through C extensions or FFI that bypass Python's socket layer are invisible to audit hooks.
- **File I/O noise:** Python's own import machinery triggers `open` events. SilentGuard filters `.pyc`/`.pyo`/`.so` files and its own internals, but some noise may remain.

### Platform & Version

- Requires **Python 3.11+**.
- `sys.addaudithook` is available since Python 3.8.
- `sys.settrace` behaviour may vary between CPython versions; not supported on alternative interpreters (PyPy, GraalPy).

## Development

```bash
# Clone and install in editable mode
git clone https://github.com/SAMEER-40/silent_guard.git
cd silent_guard
pip install -e ".[dev]"

# Run tests (use --no-cov if coverage C-tracer is unavailable)
pytest
pytest --no-cov

# Run SilentGuard against your own project's tests
silentguard test -- -q

# Type checking
mypy src/

# Linting
ruff check src/ tests/

# Benchmarks
pip install pyperf
python benchmarks/pyperf_silentguard.py
```

## License

MIT — see [LICENSE](LICENSE).


