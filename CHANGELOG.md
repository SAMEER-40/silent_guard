# Changelog

All notable changes to SilentGuard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `@guard` without parentheses and native `async def` support in `@guard()`.
- Caller `SourceLocation` resolution for all audit and asyncio runtime events.
- Event deduplication (`deduplicate_events`) with occurrence counts and optional `thread_local` session scoping.
- Blocking `socket` and `subprocess` detection inside `async` coroutine frames.
- Static AST support for import aliases, tuple `except` clauses, and docstring-only handlers.
- `.silentguardrc` `[output]` section, allow-list loading, `silentguard init`, `--strict-exit`, `--fail-on low`, and `--no-trace` on `silentguard test`.
- `--baseline` / `--update-baseline` incremental adoption support on `audit` and `ci`.
- Selective `@pytest.mark.silentguard` / `@pytest.mark.no_silentguard` markers, `silentguard` fixture, and `tmp_path` allow-listing.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) and richer SARIF 2.1.0 driver/rules metadata.

### Fixed

- `@guard(output_path=...)` now writes reports to the configured output path and avoids shared instance session state races.
- `pytest.raises` and `unittest.assertRaises` context exits no longer trigger false-positive suppressed-exception events.
- `sys.monitoring` safely acquires free tool IDs and matches frames by `code` on pop.
- CLI and pytest default `--format` / `--sg-format` no longer override `.silentguardrc` settings.

## [0.1.0] — 2024-XX-XX

### Added

- `@guard()` decorator and context manager for runtime instrumentation.
- Suppressed exception detection via `sys.settrace`.
- File I/O, network call, subprocess, and env-var mutation detection via `sys.addaudithook`.
- Thread-spawn detection.
- AST-based static source scanner (`silentguard audit`).
- CLI commands: `guard`, `audit`, `test`.
- pytest plugin with `--silentguard` flag.
- Three output formats: terminal (Rich), Markdown, single-file HTML.
- Confidence-level classification (HIGH / MEDIUM / LOW) for all detections.
- Allow-lists for file patterns and network hosts.
