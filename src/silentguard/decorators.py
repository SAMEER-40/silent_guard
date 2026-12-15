"""Public ``guard`` decorator / context-manager for SilentGuard.

Usage::

    from silentguard import guard

    @guard()
    def my_function():
        ...

    @guard
    async def my_async_function():
        ...

    # Or as a context manager:
    with guard() as session:
        do_something()
        print(session.events)
"""

from __future__ import annotations

import functools
import inspect
import threading
from collections.abc import Callable
from typing import Any, Literal, TypeVar, overload

from .core import GuardConfig, GuardSession
from .reporter import create_reporter

F = TypeVar("F", bound=Callable[..., Any])


class guard:
    """Decorator and context-manager that instruments a code region.

    Parameters match ``GuardConfig`` fields – anything not supplied gets its
    default value.

    As a decorator (with or without parentheses)::

        @guard
        def clean_function():
            ...

        @guard(detect_file_io=False)
        def another_function():
            ...

    As a context manager::

        with guard(report_format="markdown", output_path="report.md") as session:
            risky_work()
    """

    def __new__(cls, _func: Any = None, /, **kwargs: Any) -> Any:
        instance = super().__new__(cls)
        if _func is not None:
            if kwargs:
                raise TypeError("guard() accepts either a callable or keyword options, not both")
            if not callable(_func):
                raise TypeError(f"guard() expected a callable, got {type(_func).__name__}")
            instance.__init__()
            return instance(_func)
        return instance

    def __init__(self, _func: Any = None, /, **kwargs: Any) -> None:
        _ = _func
        self._config = GuardConfig(**kwargs)
        self._ctx_local = threading.local()

    # ── Decorator protocol ────────────────────────────────────────────

    @overload
    def __call__(self, func: F) -> F: ...

    @overload
    def __call__(self, *args: Any, **kwargs: Any) -> Any: ...

    def __call__(self, func: Any = None, *args: Any, **kwargs: Any) -> Any:
        if func is None:
            raise TypeError("guard() must be used as @guard or @guard() with a callable")

        if not callable(func):
            raise TypeError(
                f"guard() expected a callable, got {type(func).__name__}"
            )

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*a: Any, **kw: Any) -> Any:
                with self._make_context():
                    return await func(*a, **kw)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def wrapper(*a: Any, **kw: Any) -> Any:
            with self._make_context():
                return func(*a, **kw)

        return wrapper  # type: ignore[return-value]

    # ── Context-manager protocol ──────────────────────────────────────

    def __enter__(self) -> GuardSession:
        ctx = self._make_context()
        stack: list[_GuardContext] | None = getattr(self._ctx_local, "stack", None)
        if stack is None:
            stack = []
            self._ctx_local.stack = stack
        stack.append(ctx)
        return ctx.__enter__()

    def __exit__(self, *exc_info: object) -> Literal[False]:
        stack: list[_GuardContext] | None = getattr(self._ctx_local, "stack", None)
        if stack:
            ctx = stack.pop()
            return ctx.__exit__(*exc_info)
        return False

    # ── Internal helpers ──────────────────────────────────────────────

    def _make_context(self) -> _GuardContext:
        return _GuardContext(self._config, self)

    def _report(self, session: GuardSession) -> None:
        """Emit a report if there are events to report."""
        if not session.events:
            return
        reporter = create_reporter(session.config.report_format)
        reporter.report(
            session.events,
            session.summary(),
            output_path=session.config.output_path,
        )


class _GuardContext:
    """Thin wrapper that manages session lifecycle for a ``with`` block."""

    def __init__(self, config: GuardConfig, owner: guard) -> None:
        self._config = config
        self._owner = owner
        self._session: GuardSession | None = None

    def __enter__(self) -> GuardSession:
        self._session = GuardSession(self._config)
        self._session.start()
        return self._session

    def __exit__(self, *exc_info: object) -> Literal[False]:
        _ = exc_info
        if self._session is not None:
            self._session.stop()
            self._owner._report(self._session)
            self._session = None
        return False
