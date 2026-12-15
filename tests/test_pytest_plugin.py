"""Tests for SilentGuard pytest plugin behavior."""

from __future__ import annotations


def test_plugin_outputs_no_events_message(pytester):
    pytester.makepyfile(
        test_sample="""
        def test_ok():
            assert True
        """
    )
    result = pytester.runpytest("--silentguard", "-q")
    result.assert_outcomes(passed=1)
    stdout = result.stdout.str()
    assert "SilentGuard Report" in stdout


def test_plugin_collects_events_and_writes_markdown(pytester):
    pytester.makepyfile(
        test_sample="""
        import os

        def test_mutation():
            os.environ["SG_PLUGIN_TEST"] = "1"
            assert True
        """
    )

    out = pytester.path / "plugin_report.md"
    result = pytester.runpytest("--silentguard", "--sg-format=markdown", f"--sg-output={out}", "-q")
    result.assert_outcomes(passed=1)
    assert out.exists()
    content = out.read_text(encoding="utf-8")
    assert "SilentGuard Report" in content
    assert "Environment variable set" in content


def test_plugin_writes_html_output(pytester):
    pytester.makepyfile(
        test_sample="""
        def test_ok_html():
            assert True
        """
    )

    out = pytester.path / "plugin_report.html"
    result = pytester.runpytest("--silentguard", "--sg-format=html", f"--sg-output={out}", "-q")
    result.assert_outcomes(passed=1)
    assert out.exists()
    assert "<!DOCTYPE html>" in out.read_text(encoding="utf-8")


def test_plugin_fail_on_threshold(pytester):
    pytester.makepyfile(
        test_sample="""
        import os

        def test_mutation():
            os.environ["SG_PLUGIN_FAIL"] = "1"
            assert True
        """
    )
    result = pytester.runpytest("--silentguard", "--sg-fail-on=high", "-q")
    assert result.ret != 0


def test_plugin_quiet_when_disabled_and_no_markers(pytester):
    pytester.makepyfile(
        test_sample="""
        def test_ok():
            assert True
        """
    )
    result = pytester.runpytest("-q")
    result.assert_outcomes(passed=1)
    assert "SilentGuard" not in result.stdout.str()


def test_plugin_markers_opt_in_and_opt_out(pytester):
    pytester.makepyfile(
        test_sample="""
        import os
        import pytest

        @pytest.mark.silentguard
        def test_marked():
            os.environ["SG_MARKED_TEST"] = "1"
            assert True

        @pytest.mark.no_silentguard
        def test_opted_out():
            os.environ["SG_OPTED_OUT"] = "1"
            assert True
        """
    )
    out = pytester.path / "marked.md"
    result = pytester.runpytest("--sg-format=markdown", f"--sg-output={out}", "-q")
    result.assert_outcomes(passed=2)
    content = out.read_text(encoding="utf-8")
    assert "SG_MARKED_TEST" in content
    assert "SG_OPTED_OUT" not in content


def test_plugin_fixture_and_tmp_path_allowlist(pytester):
    pytester.makepyfile(
        test_sample="""
        import os

        def test_with_fixture(silentguard):
            os.environ["SG_FIXTURE_TEST"] = "1"
            assert any("SG_FIXTURE_TEST" in ev.description for ev in silentguard.events)

        def test_tmp_path_ignored(tmp_path):
            p = tmp_path / "note.txt"
            p.write_text("ok", encoding="utf-8")
            assert p.read_text(encoding="utf-8") == "ok"
        """
    )
    result = pytester.runpytest("--silentguard", "-q")
    result.assert_outcomes(passed=2)
    stdout = result.stdout.str()
    assert "SG_FIXTURE_TEST" in stdout
    assert "note.txt" not in stdout
