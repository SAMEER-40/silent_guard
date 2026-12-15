"""SilentGuard CLI.

Entry point registered as ``silentguard`` console script.

Commands
--------
* ``silentguard guard <file_or_module>``  – run under instrumentation.
* ``silentguard audit <path>``            – static AST scan.
* ``silentguard test [pytest_args]``      – run pytest with plugin.
* ``silentguard ci <path>``               – run audit for CI and emit SARIF.
* ``silentguard init``                    – scaffold ``.silentguardrc`` (and optional CI).
"""

from __future__ import annotations

import os
import runpy
import sys
from pathlib import Path
from typing import Any

import click

from .__version__ import __version__
from .config import (
    discover_and_load_config,
    filter_findings_against_baseline,
    merge_cli_overrides,
    save_baseline,
)
from .core import GuardSession, SourceScanner
from .reporter import create_reporter

# ── Shared options ────────────────────────────────────────────────────

_format_option = click.option(
    "-f",
    "--format",
    "report_format",
    type=click.Choice(["terminal", "markdown", "html", "sarif"]),
    default=None,
    help="Output format for the report (default: config or 'terminal').",
)

_output_option = click.option(
    "-o",
    "--output",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write report to this file path.",
)

_fail_on_option = click.option(
    "--fail-on",
    type=click.Choice(["high", "medium", "low"]),
    default=None,
    help="Exit with code 1 when findings/events meet or exceed this confidence.",
)

_CONFIG_TEMPLATE = """\
# SilentGuard configuration (TOML)
# Docs: https://github.com/SAMEER-40/silent_guard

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
ignore_file_patterns = ["tests/*", "*_test.py"]
ignore_function_patterns = []
allowed_file_patterns = [".log", "/tmp/"]
allowed_network_hosts = ["localhost", "127.0.0.1"]
min_confidence = "low"

[categories]
disabled_events = []
disabled_scan = []

[output]
report_format = "terminal"
"""

_CI_WORKFLOW_TEMPLATE = """\
name: SilentGuard

on:
  push:
    branches: [main]
  pull_request:

jobs:
  silentguard:
    uses: SAMEER-40/silent_guard/.github/workflows/silentguard.yml@main
    with:
      python-version: "3.12"
      fail-on: "high"
"""


# ── CLI group ─────────────────────────────────────────────────────────


@click.group()
@click.version_option(__version__, prog_name="silentguard")
def app() -> None:
    """SilentGuard – detect silent failures and runtime side effects."""


# ── guard ─────────────────────────────────────────────────────────────


@app.command()
@click.argument("target")
@_format_option
@_output_option
@_fail_on_option
@click.option("--no-trace", is_flag=True, help="Disable trace hooks (lowers overhead).")
@click.option(
    "--strict-exit",
    is_flag=True,
    help="Propagate non-zero exit code when the target crashes or calls sys.exit().",
)
def guard(
    target: str,
    report_format: str | None,
    output_path: str | None,
    fail_on: str | None,
    no_trace: bool,
    strict_exit: bool,
) -> None:
    """Run a Python file or module under SilentGuard instrumentation.

    TARGET can be a path to a .py file or a module name (dotted).
    """
    base = discover_and_load_config()
    config = merge_cli_overrides(
        base,
        report_format=report_format,
        output_path=output_path,
        no_trace=no_trace,
    )
    session = GuardSession(config)
    session.start()
    target_exit_code = 0

    try:
        if os.path.isfile(target):
            # Ensure the file's directory is on sys.path so relative
            # imports inside the target work.
            target_dir = os.path.dirname(os.path.abspath(target))
            if target_dir not in sys.path:
                sys.path.insert(0, target_dir)
            runpy.run_path(target, run_name="__main__")
        else:
            runpy.run_module(target, run_name="__main__", alter_sys=True)
    except SystemExit as exc:
        if isinstance(exc.code, int):
            target_exit_code = exc.code
        elif exc.code:
            target_exit_code = 1
    except Exception as exc:
        target_exit_code = 1
        click.secho(f"\n✗ Target raised an unhandled exception: {exc}", fg="red", err=True)
    finally:
        session.stop()

    _emit_runtime_report(session, config.report_format, config.output_path)
    _apply_fail_on_events(session.events, fail_on)
    if strict_exit and target_exit_code != 0:
        raise SystemExit(target_exit_code)


# ── audit ─────────────────────────────────────────────────────────────


@app.command()
@click.argument("target")
@_format_option
@_output_option
@_fail_on_option
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True),
    default=None,
    help="Ignore findings recorded in this baseline JSON file.",
)
@click.option(
    "--update-baseline",
    "update_baseline_path",
    type=click.Path(),
    default=None,
    help="Write current findings to a baseline JSON file and exit.",
)
def audit(
    target: str,
    report_format: str | None,
    output_path: str | None,
    fail_on: str | None,
    baseline_path: str | None,
    update_baseline_path: str | None,
) -> None:
    """Statically scan Python source for common risk patterns.

    TARGET can be a single .py file or a directory.
    """
    base = discover_and_load_config()
    config = merge_cli_overrides(base, report_format=report_format, output_path=output_path)
    scanner = SourceScanner(config=config)
    findings = scanner.scan(target)

    if update_baseline_path:
        save_baseline(findings, update_baseline_path)
        click.echo(f"Baseline written to {update_baseline_path} ({len(findings)} findings)")
        return

    if baseline_path:
        findings = filter_findings_against_baseline(findings, baseline_path)

    reporter = create_reporter(config.report_format)
    text = reporter.report_scan(findings, output_path=config.output_path)

    if config.report_format == "terminal":
        pass  # already printed by Rich
    else:
        if config.output_path:
            click.echo(f"Report written to {config.output_path}")
        else:
            click.echo(text)

    _apply_fail_on_findings(findings, fail_on)


# ── test ──────────────────────────────────────────────────────────────


@app.command(
    context_settings={"ignore_unknown_options": True, "allow_extra_args": True},
)
@click.pass_context
@_format_option
@_output_option
@_fail_on_option
@click.option("--no-trace", is_flag=True, help="Disable trace hooks during tests.")
def test(
    ctx: click.Context,
    report_format: str | None,
    output_path: str | None,
    fail_on: str | None,
    no_trace: bool,
) -> None:
    """Run pytest with SilentGuard enabled as a plugin.

    Extra arguments are forwarded directly to pytest.
    """
    try:
        import pytest  # noqa: WPS433
    except ImportError:
        click.secho(
            "pytest is not installed. Install it with: pip install silentguard[test]",
            fg="red",
            err=True,
        )
        raise SystemExit(1)

    base = discover_and_load_config()
    cfg = merge_cli_overrides(
        base,
        report_format=report_format,
        output_path=output_path,
        no_trace=no_trace,
    )

    # Forward all unknown args to pytest, plus our flag.
    pytest_args = list(ctx.args) + [
        "--silentguard",
        f"--sg-format={cfg.report_format}",
    ]
    if cfg.output_path:
        pytest_args.append(f"--sg-output={cfg.output_path}")
    if fail_on:
        pytest_args.append(f"--sg-fail-on={fail_on}")
    if no_trace:
        pytest_args.append("--sg-no-trace")

    raise SystemExit(pytest.main(pytest_args))


@app.command()
@click.argument("target")
@click.option("--output", "output_path", type=click.Path(), default="silentguard.sarif")
@_fail_on_option
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True),
    default=None,
    help="Ignore findings recorded in this baseline JSON file.",
)
def ci(target: str, output_path: str, fail_on: str | None, baseline_path: str | None) -> None:
    """Run audit for CI and emit SARIF."""
    base = discover_and_load_config()
    cfg = merge_cli_overrides(base, report_format="sarif", output_path=output_path)
    scanner = SourceScanner(config=cfg)
    findings = scanner.scan(target)
    if baseline_path:
        findings = filter_findings_against_baseline(findings, baseline_path)
    reporter = create_reporter("sarif")
    reporter.report_scan(findings, output_path=output_path)
    click.echo(f"Report written to {output_path}")
    _apply_fail_on_findings(findings, fail_on)


@app.command()
@click.option("--force", is_flag=True, help="Overwrite existing config files.")
@click.option("--ci", "with_ci", is_flag=True, help="Also create .github/workflows/silentguard.yml.")
def init(force: bool, with_ci: bool) -> None:
    """Create a starter .silentguardrc (and optional GitHub Actions workflow)."""
    rc_path = Path(".silentguardrc")
    if rc_path.exists() and not force:
        click.secho(".silentguardrc already exists (pass --force to overwrite).", fg="yellow")
    else:
        rc_path.write_text(_CONFIG_TEMPLATE, encoding="utf-8")
        click.echo("Created .silentguardrc")

    if with_ci:
        wf_path = Path(".github") / "workflows" / "silentguard.yml"
        if wf_path.exists() and not force:
            click.secho(f"{wf_path} already exists (pass --force to overwrite).", fg="yellow")
        else:
            wf_path.parent.mkdir(parents=True, exist_ok=True)
            wf_path.write_text(_CI_WORKFLOW_TEMPLATE, encoding="utf-8")
            click.echo(f"Created {wf_path}")


# ── Helpers ───────────────────────────────────────────────────────────


def _emit_runtime_report(
    session: GuardSession,
    report_format: str,
    output_path: str | None,
) -> None:
    """Generate and output the runtime report."""
    events = session.events
    summary = session.summary()

    reporter = create_reporter(report_format)
    text = reporter.report(events, summary, output_path=output_path)

    if report_format == "terminal":
        pass  # Rich already printed
    else:
        if output_path:
            click.echo(f"Report written to {output_path}")
        else:
            click.echo(text)


def _confidence_meets_fail_on(label: str, fail_on: str) -> bool:
    if fail_on == "high":
        return label == "high"
    if fail_on == "medium":
        return label in {"high", "medium"}
    if fail_on == "low":
        return label in {"high", "medium", "low"}
    return False


def _apply_fail_on_events(events: list[Any], fail_on: str | None) -> None:
    if not fail_on:
        return
    for event in events:
        if _confidence_meets_fail_on(event.confidence.value, fail_on):
            raise SystemExit(1)


def _apply_fail_on_findings(findings: list[Any], fail_on: str | None) -> None:
    if not fail_on:
        return
    for finding in findings:
        if _confidence_meets_fail_on(finding.confidence.value, fail_on):
            raise SystemExit(1)
