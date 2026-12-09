"""Maintainer identity is Dark; the upstream MIT credit stays."""

from __future__ import annotations

from pathlib import Path

import zerospecter
from zerospecter.core.models import Finding, ScanReport, Severity, Confidence
from zerospecter.report import generate_reports
from zerospecter.report.bundle import render_findings_md
from zerospecter.ui.theme import credits

ROOT = Path(__file__).resolve().parents[1]


def test_maintainer_identity():
    assert zerospecter.MAINTAINER == "Dark (@V_II_E)"
    assert zerospecter.MAINTAINER_NAME == "Dark"
    assert zerospecter.MAINTAINER_TELEGRAM == "@V_II_E"


def test_upstream_credit_is_kept():
    assert zerospecter.UPSTREAM_AUTHOR == "@VlP_12"
    assert "AlmunharifHamoudi" in zerospecter.UPSTREAM_GITHUB
    assert "@VlP_12" in zerospecter.UPSTREAM_LINE


def test_banner_credits_name_both():
    text = credits().plain
    assert "Dark (@V_II_E)" in text
    assert "@VlP_12" in text


def test_json_report_carries_maintainer_and_upstream(tmp_path):
    report = ScanReport(target="https://example.test", completed=True)
    paths = generate_reports(report, tmp_path, formats=["json"])
    payload = paths["json"].read_text()
    assert "Dark (@V_II_E)" in payload
    assert "@VlP_12" in payload
    assert '"maintainer"' in payload
    assert '"upstream"' in payload


def test_html_report_names_both(tmp_path):
    report = ScanReport(target="https://example.test", completed=True)
    paths = generate_reports(report, tmp_path, formats=["html"])
    html = paths["html"].read_text()
    assert "Dark (@V_II_E)" in html
    assert "@VlP_12" in html
    assert "Maintained by" in html


def test_findings_md_names_both():
    report = ScanReport(target="https://example.test", completed=True)
    text = render_findings_md(report)
    assert "Dark (@V_II_E)" in text
    assert "@VlP_12" in text
    assert "MIT" in text


def test_license_is_untouched_and_still_mit():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Permission is hereby granted" in license_text


def test_readme_keeps_the_upstream_credit():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Dark" in readme and "@V_II_E" in readme
    assert "@VlP_12" in readme
    assert "AlmunharifHamoudi" in readme
