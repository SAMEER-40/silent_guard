"""Configuration loading for SilentGuard."""

from __future__ import annotations

import json
import os
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

from .utils import Confidence, GuardConfig, ScanFinding


def discover_config_path(start_dir: str | None = None) -> str | None:
    current = os.path.abspath(start_dir or os.getcwd())
    while True:
        candidate = os.path.join(current, ".silentguardrc")
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def load_guard_config(config_path: str | None) -> GuardConfig:
    if not config_path:
        return GuardConfig()

    with open(config_path, "rb") as f:
        raw: dict[str, Any] = tomllib.load(f)

    cfg = GuardConfig()
    _apply_runtime_flags(cfg, raw)
    _apply_filter_flags(cfg, raw)
    _apply_category_flags(cfg, raw)
    _apply_output_flags(cfg, raw)
    return cfg


def discover_and_load_config(start_dir: str | None = None) -> GuardConfig:
    return load_guard_config(discover_config_path(start_dir))


def merge_cli_overrides(
    base: GuardConfig,
    *,
    report_format: str | None = None,
    output_path: str | None = None,
    no_trace: bool | None = None,
) -> GuardConfig:
    cfg = GuardConfig(**vars(base))
    if report_format is not None:
        cfg.report_format = report_format
    if output_path is not None:
        cfg.output_path = output_path
    if no_trace:
        cfg.detect_suppressed_exceptions = False
    return cfg


def _apply_runtime_flags(cfg: GuardConfig, raw: dict[str, Any]) -> None:
    sources = [raw, raw.get("runtime", {})]
    bool_keys = [
        "detect_suppressed_exceptions",
        "detect_file_io",
        "detect_network",
        "detect_subprocess",
        "detect_env_mutation",
        "detect_global_mutation",
        "detect_threading",
        "detect_asyncio",
        "thread_local",
        "deduplicate_events",
    ]
    for src in sources:
        if not isinstance(src, dict):
            continue
        for key in bool_keys:
            value = src.get(key)
            if isinstance(value, bool):
                setattr(cfg, key, value)


def _apply_filter_flags(cfg: GuardConfig, raw: dict[str, Any]) -> None:
    for src in (raw.get("filters", {}), raw.get("ignore", {}), raw):
        if not isinstance(src, dict):
            continue
        files = src.get("ignore_file_patterns") or src.get("files")
        funcs = src.get("ignore_function_patterns") or src.get("functions")
        allowed_files = src.get("allowed_file_patterns")
        allowed_hosts = src.get("allowed_network_hosts")
        min_conf = src.get("min_confidence")

        if isinstance(files, list):
            cfg.ignore_file_patterns = [str(x) for x in files]
        if isinstance(funcs, list):
            cfg.ignore_function_patterns = [str(x) for x in funcs]
        if isinstance(allowed_files, list):
            cfg.allowed_file_patterns = [str(x) for x in allowed_files]
        if isinstance(allowed_hosts, list):
            cfg.allowed_network_hosts = [str(x) for x in allowed_hosts]
        if isinstance(min_conf, str):
            cfg.min_confidence = _parse_confidence(min_conf)


def _apply_output_flags(cfg: GuardConfig, raw: dict[str, Any]) -> None:
    for src in (raw, raw.get("output", {})):
        if not isinstance(src, dict):
            continue
        fmt = src.get("report_format") or src.get("format")
        out = src.get("output_path") or src.get("output")
        if isinstance(fmt, str) and fmt.strip():
            cfg.report_format = fmt.strip().lower()
        if isinstance(out, str) and out.strip():
            cfg.output_path = out.strip()


def _apply_category_flags(cfg: GuardConfig, raw: dict[str, Any]) -> None:
    categories = raw.get("categories", {})
    if not isinstance(categories, dict):
        return

    disabled_events = categories.get("disabled_events") or categories.get("disabled_event_categories")
    disabled_scan = categories.get("disabled_scan") or categories.get("disabled_scan_categories")
    if isinstance(disabled_events, list):
        cfg.disabled_event_categories = [str(x) for x in disabled_events]
    if isinstance(disabled_scan, list):
        cfg.disabled_scan_categories = [str(x) for x in disabled_scan]

    events_table = categories.get("events", {})
    if isinstance(events_table, dict):
        for key, enabled in events_table.items():
            if enabled is False and key not in cfg.disabled_event_categories:
                cfg.disabled_event_categories.append(str(key))

    scan_table = categories.get("scan", {})
    if isinstance(scan_table, dict):
        for key, enabled in scan_table.items():
            if enabled is False and key not in cfg.disabled_scan_categories:
                cfg.disabled_scan_categories.append(str(key))


def _parse_confidence(value: str) -> Confidence:
    v = value.strip().lower()
    if v == "high":
        return Confidence.HIGH
    if v == "medium":
        return Confidence.MEDIUM
    return Confidence.LOW


def _finding_fingerprint(finding: ScanFinding) -> tuple[str, str, str, str]:
    try:
        rel = os.path.relpath(finding.file, os.getcwd())
    except ValueError:
        rel = finding.file
    norm_file = rel.replace("\\", "/")
    return (
        norm_file,
        finding.category,
        finding.function or "",
        finding.snippet.strip(),
    )


def save_baseline(findings: list[ScanFinding], path: str) -> None:
    """Persist static audit finding fingerprints to a JSON baseline file."""
    counts = Counter(_finding_fingerprint(f) for f in findings)
    entries = [
        {
            "file": fp[0],
            "category": fp[1],
            "function": fp[2],
            "snippet": fp[3],
            "count": count,
        }
        for fp, count in sorted(counts.items())
    ]
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"version": 1, "entries": entries}, indent=2) + "\n",
        encoding="utf-8",
    )


def filter_findings_against_baseline(
    findings: list[ScanFinding],
    baseline_path: str,
) -> list[ScanFinding]:
    """Return only findings not already recorded in *baseline_path*."""
    raw = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    entries = raw.get("entries", []) if isinstance(raw, dict) else []
    budget: Counter[tuple[str, str, str, str]] = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        fp = (
            str(entry.get("file", "")),
            str(entry.get("category", "")),
            str(entry.get("function", "")),
            str(entry.get("snippet", "")),
        )
        budget[fp] += int(entry.get("count", 1))

    remaining: list[ScanFinding] = []
    for finding in findings:
        fp = _finding_fingerprint(finding)
        if budget[fp] > 0:
            budget[fp] -= 1
            continue
        remaining.append(finding)
    return remaining
