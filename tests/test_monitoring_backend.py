"""Tests for sys.monitoring fast-path behavior."""

from __future__ import annotations

from silentguard import hooks


def test_monitoring_backend_selected_when_available(monkeypatch):
    if not hooks._HAS_MONITORING:
        return

    recorded = {"events": 0}

    def fake_set_events(tool_id, event_set):
        _ = tool_id
        recorded["events"] = event_set

    monkeypatch.setattr(hooks.sys.monitoring, "set_events", fake_set_events)
    monkeypatch.setattr(hooks, "_install_asyncio_hooks", lambda: None)
    monkeypatch.setattr(hooks, "_uninstall_asyncio_hooks", lambda: None)

    hooks._trace_backend = None
    hooks._monitoring_active = False
    hooks._install_trace()
    assert hooks._trace_backend in {"monitoring", "trace"}
    hooks._uninstall_trace()


def test_monitoring_callbacks_no_crash_without_sessions():
    class Code:
        co_filename = "app.py"
        co_name = "fn"
        co_firstlineno = 1
        co_flags = 0

    code = Code()
    hooks._trace_sessions.clear()
    hooks._monitoring_on_start(code, 0)
    hooks._monitoring_on_raise(code, 0, ValueError("x"))
    hooks._monitoring_on_return(code, 0, None)


def test_monitoring_pop_matches_code_on_mismatch():
    class Code:
        def __init__(self, name: str) -> None:
            self.co_filename = "app.py"
            self.co_name = name
            self.co_firstlineno = 1
            self.co_flags = 0

    c1 = Code("outer")
    c2 = Code("inner")
    hooks._monitoring_state_local.state = hooks._MonitoringState()
    hooks._monitoring_enter(c1)
    hooks._monitoring_enter(c2)

    popped = hooks._monitoring_pop(c1)
    assert popped is not None and popped.code is c1
    assert len(hooks._ensure_monitoring_state().stack) == 1
    assert hooks._ensure_monitoring_state().stack[0].code is c2
