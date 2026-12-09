"""One folder per scan, findings.md, and the paths the run prints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from zerospecter.core.models import (
    Finding,
    ScanReport,
    ScanStats,
    Severity,
    Confidence,
)
from zerospecter.report import bundle


def make_report(findings: list[Finding] | None = None, completed: bool = True) -> ScanReport:
    report = ScanReport(target="https://example.test", completed=completed)
    report.started_at = datetime(2026, 12, 9, 0, 30, tzinfo=timezone.utc)
    report.finished_at = report.started_at + timedelta(seconds=95)
    report.stats = ScanStats(requests=1204, bytes_received=2048 * 1024)
    report.findings = findings or []
    report.recount()
    return report


def finding(title: str, severity: Severity, check: str = "xss-reflected", impact: str = "") -> Finding:
    return Finding(
        title=title,
        severity=severity,
        confidence=Confidence.HIGH,
        module="vuln",
        check=check,
        endpoint="https://example.test/search?q=1",
        impact=impact,
    )


def test_folder_name_sorts_by_date_and_names_the_host():
    report = make_report()
    name = bundle.folder_name(report)
    assert name.startswith("example.test_")
    assert name.endswith(report.scan_id[:6])
    later = make_report()
    later.started_at = report.started_at + timedelta(days=1)
    assert bundle.folder_name(later) > name  # date before id: sorts chronologically


def test_second_scan_in_the_same_minute_gets_a_suffix(tmp_path):
    report = make_report()
    first = bundle.scan_folder(tmp_path, report)
    first.mkdir()
    second = bundle.scan_folder(tmp_path, report)
    assert second != first
    assert second.name.endswith("-2")


def test_desktop_root_is_the_private_reports_dir(monkeypatch):
    monkeypatch.delenv("PREFIX", raising=False)
    monkeypatch.delenv("TERMUX_VERSION", raising=False)
    assert bundle.reports_root().name == "reports"


def test_termux_uses_shared_downloads_when_storage_exists(monkeypatch, tmp_path):
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    home = tmp_path / "home"
    (home / "storage" / "downloads").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    root = bundle.reports_root()
    assert root == home / "storage" / "downloads" / "ZeroSpecter"


def test_termux_falls_back_without_shared_storage(monkeypatch, tmp_path):
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("ZEROSPECTER_HOME", str(tmp_path / "apphome"))
    root = bundle.reports_root()
    assert root.name == "reports"
    assert "storage" not in str(root)


def test_bundle_writes_every_format_plus_findings(tmp_path):
    report = make_report([finding("Reflected XSS", Severity.HIGH)])
    paths = bundle.write_bundle(report, tmp_path)
    folder = paths["dir"]
    assert folder.parent == tmp_path
    for fmt in ("html", "json", "csv", "sarif"):
        assert paths[fmt].exists()
        assert paths[fmt].parent == folder
    assert paths["findings_md"].exists()
    assert paths["findings_md"].name == "findings.md"


def test_findings_md_groups_by_severity_with_check_url_and_meaning(tmp_path):
    report = make_report(
        [
            finding("Reflected XSS", Severity.HIGH, impact="Script runs in the victim's session."),
            finding("Missing HSTS", Severity.LOW, check="security-headers"),
            finding("Server banner", Severity.INFO, check="banner"),
        ]
    )
    text = bundle.render_findings_md(report)
    assert "## HIGH (1)" in text
    assert "## LOW (1)" in text
    assert "## INFO (1)" in text
    assert "`xss-reflected`" in text
    assert "https://example.test/search?q=1" in text
    assert "Script runs in the victim's session." in text
    # severity order: HIGH before LOW before INFO
    assert text.index("## HIGH") < text.index("## LOW") < text.index("## INFO")


def test_findings_md_header_carries_the_run_facts():
    text = bundle.render_findings_md(make_report())
    assert "**Target:** https://example.test" in text
    assert "**Duration:** 1m 35s" in text
    assert "**Requests:** 1,204" in text
    assert "**Result:** completed" in text


def test_clean_run_says_so_and_says_why():
    text = bundle.render_findings_md(make_report())
    assert "## No findings" in text
    assert "nothing matched" in text
    assert "does not prove" in text  # the honest caveat
    assert text.strip()  # never an empty file


def test_partial_run_is_marked_partial():
    report = make_report(completed=False)
    report.interrupted = True
    text = bundle.render_findings_md(report)
    assert "**partial**" in text
    assert "interrupted" in text
    # partial reports still carry the findings collected so far
    assert "## No findings" in text


def test_findings_md_lists_modules_that_did_not_run():
    report = make_report([finding("Reflected XSS", Severity.HIGH)])
    from zerospecter.core.models import CoverageEntry, ModuleStatus

    report.coverage = [
        CoverageEntry(module="vuln", status=ModuleStatus.COMPLETED),
        CoverageEntry(module="infra", status=ModuleStatus.SKIPPED, reason="cancelled by user"),
    ]
    text = bundle.render_findings_md(report)
    assert "## What was not tested" in text
    assert "`infra` - cancelled by user" in text


def test_file_uri_is_openable(tmp_path):
    target = tmp_path / "report.html"
    target.write_text("<html></html>")
    uri = bundle.file_uri(target)
    assert uri.startswith("file://")
    assert uri.endswith("report.html")


def test_write_bundle_force_reuses_the_same_folder(tmp_path):
    report = make_report()
    first = bundle.write_bundle(report, tmp_path)
    second = bundle.write_bundle(report, tmp_path, force=True)
    assert first["dir"] == second["dir"]


def test_partial_run_names_modules_it_never_reached():
    report = make_report()
    report.completed = False
    report.interrupted = True
    report.config_snapshot = {"modules": ["vuln", "dirs"]}
    from zerospecter.core.models import CoverageEntry, ModuleStatus

    report.coverage = [CoverageEntry(module="dirs", status=ModuleStatus.COMPLETED)]
    text = bundle.render_findings_md(report)
    assert "**Not reached:** vuln" in text
    assert "the run stopped before these modules started" in text


def test_completed_run_has_no_not_reached_line():
    report = make_report()
    report.config_snapshot = {"modules": ["vuln"]}
    from zerospecter.core.models import CoverageEntry, ModuleStatus

    report.coverage = [CoverageEntry(module="vuln", status=ModuleStatus.COMPLETED)]
    assert "Not reached" not in bundle.render_findings_md(report)


def test_root_for_honours_an_explicit_directory(tmp_path):
    assert bundle.root_for(str(tmp_path / "mine")) == tmp_path / "mine"


def test_root_for_ignores_the_settings_default_on_termux(monkeypatch, tmp_path):
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    home = tmp_path / "home"
    (home / "storage" / "downloads").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("ZEROSPECTER_HOME", str(home / ".zerospecter"))
    default = home / ".zerospecter" / "reports"
    assert bundle.root_for(str(default)) == home / "storage" / "downloads" / "ZeroSpecter"


def test_root_for_without_output_dir_uses_the_platform_default(monkeypatch, tmp_path):
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    home = tmp_path / "home"
    (home / "storage" / "downloads").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    assert bundle.root_for(None) == home / "storage" / "downloads" / "ZeroSpecter"
