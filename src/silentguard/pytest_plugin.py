"""pytest plugin for SilentGuard.

Registered via the ``pytest11`` entry-point in ``pyproject.toml`` so that
``pytest`` auto-discovers it when SilentGuard is installed.

Enable globally with ``--silentguard`` on the pytest command line (or via
``silentguard test``), selectively via ``@pytest.mark.silentguard``, or assert
on events directly with the ``silentguard`` fixture.
"""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import replace
from typing import Any

import pytest

from .config import discover_and_load_config, merge_cli_overrides
from .core import GuardSession
from .reporter import create_reporter


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("silentguard", "SilentGuard runtime diagnostics")
    group.addoption(
        "--silentguard",
        action="store_true",
        default=False,
        help="Enable SilentGuard instrumentation during tests.",
    )
    group.addoption(
        "--sg-format",
        type=str,
        default=None,
        help="Report format: terminal | markdown | html | sarif (default: config or terminal).",
    )
    group.addoption(
        "--sg-output",
        type=str,
        default=None,
        help="Write the aggregate report to this file.",
    )
    group.addoption(
        "--sg-fail-on",
        type=str,
        default=None,
        help="Fail if SilentGuard detects confidence >= threshold (high|medium|low).",
    )
    group.addoption(
        "--sg-no-trace",
        action="store_true",
        default=False,
        help="Disable suppressed-exception tracing during tests.",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "silentguard: enable SilentGuard on a test")
    config.addinivalue_line("markers", "no_silentguard: disable SilentGuard on a test")
    global_enabled = bool(config.getoption("silentguard", default=False))
    plugin = SilentGuardPlugin(config, global_enabled=global_enabled)
    config.pluginmanager.register(plugin, "silentguard-plugin")


@pytest.fixture
def silentguard(request: pytest.FixtureRequest) -> Generator[GuardSession, None, None]:
    """Provide a per-test ``GuardSession`` for explicit assertions."""
    base = discover_and_load_config(str(request.config.rootpath))
    cfg = merge_cli_overrides(
        base,
        report_format=request.config.getoption("sg_format", None),
        output_path=request.config.getoption("sg_output", None),
        no_trace=bool(request.config.getoption("sg_no_trace", False)),
    )
    session = GuardSession(cfg)
    request.node._sg_fixture_session = session
    session.start()
    try:
        yield session
    finally:
        session.stop()


class SilentGuardPlugin:
    """Wraps each test in a ``GuardSession`` and aggregates results."""

    def __init__(self, config: pytest.Config, *, global_enabled: bool = True) -> None:
        self._config = config
        self._global_enabled = global_enabled
        self._ran_any_session = False
        self._all_events: list[tuple[str, list[Any]]] = []  # (nodeid, events)
        base = discover_and_load_config(str(config.rootpath))
        self._guard_config = merge_cli_overrides(
            base,
            report_format=config.getoption("sg_format", None),
            output_path=config.getoption("sg_output", None),
            no_trace=bool(config.getoption("sg_no_trace", False)),
        )
        self._fail_on = config.getoption("sg_fail_on", None)

    def _should_guard_item(self, item: pytest.Item) -> bool:
        if item.get_closest_marker("no_silentguard") is not None:
            return False
        if self._global_enabled:
            return True
        return item.get_closest_marker("silentguard") is not None

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Item) -> Generator[None, None, None]:
        fixture_session: GuardSession | None = getattr(item, "_sg_fixture_session", None)
        if fixture_session is not None:
            self._ran_any_session = True
            yield
            events = fixture_session.events
            if events:
                self._all_events.append((item.nodeid, events))
            return

        if not self._should_guard_item(item):
            yield
            return

        self._ran_any_session = True
        cfg = replace(
            self._guard_config,
            allowed_file_patterns=list(self._guard_config.allowed_file_patterns),
        )
        funcargs = getattr(item, "funcargs", None)
        if isinstance(funcargs, dict) and "tmp_path" in funcargs:
            cfg.allowed_file_patterns.append(str(funcargs["tmp_path"]))

        session = GuardSession(cfg)
        session.start()
        try:
            yield
        finally:
            session.stop()
            events = session.events
            if events:
                self._all_events.append((item.nodeid, events))

    def pytest_terminal_summary(
        self,
        terminalreporter: Any,
        exitstatus: int,
        config: pytest.Config,
    ) -> None:
        _ = exitstatus
        _ = config
        if not self._global_enabled and not self._ran_any_session:
            return

        if not self._all_events:
            terminalreporter.write_line("")
            terminalreporter.write_line(
                "SilentGuard: ✓ No runtime side effects detected.", green=True
            )
            return

        fmt = self._guard_config.report_format
        output_path = self._guard_config.output_path
        reporter = create_reporter(fmt)

        # Flatten events with test-id context.
        flat_events: list[Any] = []
        for nodeid, events in self._all_events:
            for ev in events:
                ev.details["test"] = nodeid
                flat_events.append(ev)

        summary = {
            "total_events": len(flat_events),
            "total_occurrences": sum(ev.count for ev in flat_events),
            "by_kind": _count_by(flat_events, lambda e: e.kind.value),
            "by_confidence": _count_by(flat_events, lambda e: e.confidence.value),
            "duration_seconds": 0,
            "tests_with_events": len(self._all_events),
        }

        text = reporter.report(flat_events, summary, output_path=output_path)

        if fmt == "terminal":
            pass  # Rich already printed
        elif output_path:
            terminalreporter.write_line(f"\nSilentGuard report written to {output_path}")
        else:
            terminalreporter.write_line(text)

        if self._fail_on:
            should_fail = False
            for ev in flat_events:
                label = ev.confidence.value
                if self._fail_on == "high" and label == "high":
                    should_fail = True
                    break
                if self._fail_on == "medium" and label in {"high", "medium"}:
                    should_fail = True
                    break
                if self._fail_on == "low" and label in {"high", "medium", "low"}:
                    should_fail = True
                    break
            if should_fail:
                terminalreporter._session.exitstatus = 1


def _count_by(events: list[Any], key_fn: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ev in events:
        k = key_fn(ev)
        counts[k] = counts.get(k, 0) + 1
    return counts
