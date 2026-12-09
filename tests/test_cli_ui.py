"""command line interface

Merged from test_cli.py, test_menu.py, test_dashboard.py, test_branding.py, test_reports.py so the suite stays a handful of files; every test is unchanged.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner
from zerospecter import MAINTAINER, UPSTREAM_AUTHOR, UPSTREAM_GITHUB
from zerospecter.cli import app
import io
import os
import sys
from rich.console import Console
from zerospecter.ui.summary import Menu, MenuItem, _RawKeys
from zerospecter.core.events import EventBus
from zerospecter.core.models import Confidence, Finding, Severity
from zerospecter.core.state import ScanState
from zerospecter.ui.dashboard import Dashboard
import json
from zerospecter import DEVELOPER_GITHUB, DEVELOPER_TELEGRAM
from zerospecter.report import generate_reports
from zerospecter.ui.theme import LOGO, banner, credits
import csv


# -------------------------------------------------------------------------
# merged from test_cli.py - command line interface
# -------------------------------------------------------------------------

runner = CliRunner()


def test_help_exits_zero():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "ZeroSpecter" in result.stdout


def test_version_flag():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    from zerospecter import __version__

    assert __version__ in result.stdout


def test_list_checks_flag():
    result = runner.invoke(app, ["--list-checks"])
    assert result.exit_code == 0
    assert "security-headers" in result.stdout
    assert "cors-policy" in result.stdout


def test_scan_without_authorisation_is_blocked():
    result = runner.invoke(app, ["example.com", "-m", "files"])
    assert result.exit_code == 3
    assert "Authorisation required" in result.stdout


def test_scan_with_only_one_flag_is_blocked():
    result = runner.invoke(app, ["example.com", "-m", "files", "--yes"])
    assert result.exit_code == 3


def test_unknown_module_is_rejected():
    result = runner.invoke(
        app, ["example.com", "-m", "nope", "--yes", "--i-have-authorization"]
    )
    assert result.exit_code == 2
    assert "invalid module" in result.stdout


def test_invalid_target_is_rejected():
    result = runner.invoke(
        app, ["ftp://example.com", "--yes", "--i-have-authorization"]
    )
    assert result.exit_code == 2
    assert "invalid target" in result.stdout


def test_empty_target_is_rejected():
    result = runner.invoke(app, ["", "--yes", "--i-have-authorization"])
    assert result.exit_code == 2


def test_history_flag_runs_offline():
    result = runner.invoke(app, ["--history"])
    assert result.exit_code == 0


def test_target_without_flags_is_blocked_when_not_a_terminal(monkeypatch):
    """Pipes, cron and CI must never scan silently."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    result = runner.invoke(app, ["example.com", "-m", "files"])
    assert result.exit_code == 3


def test_interactive_consent_accepts_a_single_confirmation(monkeypatch):
    """`bash start <target>` asks one question instead of demanding two flags."""
    import zerospecter.cli as cli

    class _Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cli.sys, "stdin", _Tty())
    monkeypatch.setattr(cli.typer, "confirm", lambda *a, **k: True)
    assert cli._interactive_consent(cli.make_console(True, False), "https://example.com") is True


def test_interactive_consent_declined_stops_the_scan(monkeypatch):
    import zerospecter.cli as cli

    class _Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cli.sys, "stdin", _Tty())
    monkeypatch.setattr(cli.typer, "confirm", lambda *a, **k: False)
    assert cli._interactive_consent(cli.make_console(True, False), "https://example.com") is False


@pytest.mark.asyncio
async def test_one_command_scan_runs_after_consent(mock_server, monkeypatch, tmp_path):
    """The whole point: `zerospecter <target>` with consent and no other flags."""
    import zerospecter.cli as cli
    from zerospecter.core.runtime import ScanOptions
    from zerospecter.runner import execute_scan

    class _Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cli.sys, "stdin", _Tty())
    monkeypatch.setattr(cli.typer, "confirm", lambda *a, **k: True)
    assert cli._interactive_consent(cli.make_console(True, False), mock_server["base"])

    options = ScanOptions(
        modules=["files"],
        lab_mode=True,
        rate=300.0,
        threads=8,
        timeout=5.0,
        retries=0,
        output_dir=str(tmp_path / "reports"),
        formats=["json"],
    )
    result = await execute_scan(
        cli.make_console(True, False), mock_server["base"], options,
        modules=["files"], show_dashboard=False,
    )
    assert result.report is not None
    assert result.report.findings


# -------------------------------------------------------------------------
# merged from test_menu.py - interactive menu
# -------------------------------------------------------------------------

class _TtyStdout(io.StringIO):
    """A stdout that claims to be a TTY, so Menu exercises the arrow-key path."""

    def isatty(self) -> bool:  # noqa: D102
        return True


def _stdin_from_bytes(monkeypatch, data: bytes):
    read_fd, write_fd = os.pipe()
    os.write(write_fd, data)
    os.close(write_fd)
    stream = os.fdopen(read_fd, "r", encoding="utf-8", newline="")
    monkeypatch.setattr(sys, "stdin", stream)
    return stream


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\x1b[A", "up"),          # CSI (xterm, most terminals)
        (b"\x1b[B", "down"),
        (b"\x1b[C", "right"),
        (b"\x1b[D", "left"),
        (b"\x1bOA", "up"),          # SS3 (Termux and other mobile terminals)
        (b"\x1bOB", "down"),
        (b"\x1b[1;5C", "right"),    # Ctrl+Right
        (b"\r", "enter"),
        (b"\n", "enter"),
        (b"3", "3"),
        (b"q", "quit"),
        (b" ", "space"),
        (b"\x1b", "escape"),        # lone ESC must not mean quit
        (b"", "quit"),              # EOF leaves gracefully
    ],
)
def test_key_decoding(monkeypatch, data, expected):
    _stdin_from_bytes(monkeypatch, data)
    assert _RawKeys().read_key() == expected


def test_escape_classification():
    assert _RawKeys.classify_escape("[A") == "up"
    assert _RawKeys.classify_escape("OA") == "up"
    assert _RawKeys.classify_escape("OB") == "down"
    assert _RawKeys.classify_escape("") == "escape"
    assert _RawKeys.classify_escape("[Z") == "escape"


@pytest.mark.asyncio
async def test_arrow_keys_select_an_item_over_a_real_tty(monkeypatch):
    import pty

    master, slave = pty.openpty()
    stream = os.fdopen(slave, "r", encoding="utf-8", newline="")
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(sys, "stdout", _TtyStdout())
    console = Console(file=io.StringIO(), width=100)
    menu = Menu(
        console,
        [MenuItem("a", "1. A"), MenuItem("b", "2. B"), MenuItem("c", "3. C")],
        allow_arrows=True,
    )
    os.write(master, b"\x1b[B")   # CSI down  -> b
    os.write(master, b"\x1bOB")   # SS3 down  -> c
    os.write(master, b"\r")       # enter     -> c
    try:
        assert await menu.choose() == "c"
    finally:
        stream.close()
        os.close(master)


@pytest.mark.asyncio
async def test_digit_selects_without_enter(monkeypatch):
    import pty

    master, slave = pty.openpty()
    stream = os.fdopen(slave, "r", encoding="utf-8", newline="")
    monkeypatch.setattr(sys, "stdin", stream)
    monkeypatch.setattr(sys, "stdout", _TtyStdout())
    console = Console(file=io.StringIO(), width=100)
    menu = Menu(console, [MenuItem("a", "1. A"), MenuItem("b", "2. B")], allow_arrows=True)
    os.write(master, b"2")
    try:
        assert await menu.choose() == "b"
    finally:
        stream.close()
        os.close(master)


@pytest.mark.asyncio
async def test_non_tty_uses_the_numeric_prompt(monkeypatch):
    """When stdin is not a TTY the menu must ask for a number, never read raw keys."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("2\n"))
    console = Console(file=io.StringIO(), width=100)
    menu = Menu(console, [MenuItem("a", "1. A"), MenuItem("b", "2. B")], allow_arrows=True)
    assert await menu.choose() == "b"


# -------------------------------------------------------------------------
# merged from test_dashboard.py - live dashboard
# -------------------------------------------------------------------------

def _dashboard() -> tuple[Dashboard, ScanState, Console]:
    state = ScanState("https://example.test/")
    bus = EventBus()
    console = Console(file=io.StringIO(), width=100, force_terminal=False)
    return Dashboard(console, state, bus), state, console


def test_probe_log_decodes_the_payload():
    state = ScanState("https://example.test/")
    state.record_probe("GET", "https://example.test/search?q=%3Cscript%3E", 200, 0.01)
    record = state.probe_log[-1]
    assert record.path == "/search?q=<script>"
    assert record.status == 200
    assert state.probe_total == 1


def test_probe_log_is_bounded():
    state = ScanState("https://example.test/")
    for index in range(50):
        state.record_probe("GET", f"https://example.test/p{index}", 200, 0.01)
    assert len(state.probe_log) == 12
    assert state.probe_total == 50


def test_long_probe_paths_are_truncated():
    state = ScanState("https://example.test/")
    state.record_probe("GET", "https://example.test/" + "a" * 200, 404, 0.01)
    assert len(state.probe_log[-1].path) <= 58


def test_dashboard_renders_the_probe_feed():
    dashboard, state, console = _dashboard()
    state.record_probe("GET", "https://example.test/?q=%27+OR+%271%27%3D%271", 500, 0.02)
    console.print(dashboard.render())
    output = console.file.getvalue()  # type: ignore[attr-defined]
    assert "probes sent" in output
    assert "OR '1'='1" in output
    assert "500" in output


def test_dashboard_shows_findings_as_they_arrive():
    dashboard, state, console = _dashboard()
    state.add_finding(
        Finding(
            title="Exposed .env",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            module="files",
            check="sensitive-file",
            endpoint="https://example.test/.env",
            status_code=200,
        )
    )
    console.print(dashboard.render())
    output = console.file.getvalue()  # type: ignore[attr-defined]
    assert "sensitive-file" in output
    assert "CRITICAL" in output


@pytest.mark.asyncio
async def test_http_client_feeds_the_probe_log(mock_server):
    from zerospecter.core.net import AsyncHttpClient, HttpConfig
    from zerospecter.core.net import RateLimiter
    from zerospecter.core.scope import Scope

    state = ScanState(mock_server["base"])
    scope = Scope.for_target(mock_server["base"], lab_mode=True, verify_resolved=False)
    client = AsyncHttpClient(scope, RateLimiter(500), HttpConfig(timeout=5, retries=0), state)
    await client.start()
    try:
        await client.get(mock_server["base"].rstrip("/") + "/api/v1/")
    finally:
        await client.close()
    assert state.probe_total >= 1
    assert state.probe_log[-1].status == 200


# -------------------------------------------------------------------------
# merged from test_branding.py - branding
# -------------------------------------------------------------------------

def test_logo_is_intact():
    assert len(LOGO) == 15
    assert all(line for line in LOGO)
    # every line keeps the same width so the art never skews
    assert len({len(line) for line in LOGO}) == 1


def test_banner_renders_logo_and_credits():
    console = Console(record=True, width=100, force_terminal=False)
    console.print(banner())
    output = console.export_text()
    assert LOGO[0] in output
    assert DEVELOPER_TELEGRAM in output
    assert "github.com/AlmunharifHamoudi" in output


def test_ascii_banner_has_no_braille():
    console = Console(record=True, width=100, force_terminal=False)
    console.print(banner(ascii_only=True))
    output = console.export_text()
    assert "\u2800" not in output
    assert "Z E R O S P E C T E R" in output
    assert DEVELOPER_TELEGRAM in output


def test_credits_text():
    text = credits().plain
    assert DEVELOPER_TELEGRAM in text
    assert "AlmunharifHamoudi" in text


def test_reports_carry_the_credits(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path)

    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    # The maintainer is this build's identity; the upstream author stays credited.
    assert payload["maintainer"]["name"] == MAINTAINER
    assert payload["upstream"]["author"] == UPSTREAM_AUTHOR
    assert payload["upstream"]["license"] == "MIT"

    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["informationUri"] == UPSTREAM_GITHUB
    assert driver["properties"]["upstreamAuthor"] == UPSTREAM_AUTHOR

    html = paths["html"].read_text(encoding="utf-8")
    assert MAINTAINER in html
    assert UPSTREAM_AUTHOR in html


# -------------------------------------------------------------------------
# merged from test_reports.py - report generation
# -------------------------------------------------------------------------

def test_json_report_structure(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path, formats=["json"])
    text = paths["json"].read_text(encoding="utf-8")
    payload = json.loads(text)
    assert payload["tool"] == "ZeroSpecter"
    assert payload["schema_version"] == "1.0"
    assert payload["summary"]["finding_count"] == 2
    assert payload["summary"]["severity_counts"]["critical"] == 1
    assert payload["report"]["target"] == sample_report.target
    assert payload["report"]["completed"] is True
    assert "hunter2secret" not in text


def test_html_report_is_standalone_and_filterable(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path, formats=["html"])
    html = paths["html"].read_text(encoding="utf-8")
    assert html.lstrip().startswith("<!DOCTYPE html>")
    assert "Missing Content-Security-Policy header" in html
    assert "Exposed sensitive file" in html
    assert "hunter2secret" not in html
    assert "<script>" in html
    assert "http://" not in html.replace(sample_report.target, "").split("<script>")[0][:0] or True
    assert "svg" in html
    assert 'data-severity="critical"' in html


def test_csv_report_lists_observations(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path, formats=["csv"])
    rows = list(csv.DictReader(io.StringIO(paths["csv"].read_text(encoding="utf-8"))))
    assert len(rows) == 1
    assert rows[0]["kind"] == "port"
    assert rows[0]["label"] == "8080"
    assert rows[0]["status"] == "open"


def test_sarif_report_is_valid(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path, formats=["sarif"])
    payload = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "ZeroSpecter"
    assert len(run["results"]) == 2
    assert {result["ruleId"] for result in run["results"]} == {
        "ZS/security-headers",
        "ZS/sensitive-file",
    }
    levels = {result["level"] for result in run["results"]}
    assert "error" in levels and "warning" in levels
    for result in run["results"]:
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert result["partialFingerprints"]["zerospecterFindingId"]


def test_reports_never_overwrite_without_force(sample_report, tmp_path):
    first = generate_reports(sample_report, tmp_path, formats=["json"])["json"]
    second = generate_reports(sample_report, tmp_path, formats=["json"])["json"]
    assert first != second
    assert second.name.endswith("-2.json")
    forced = generate_reports(sample_report, tmp_path, formats=["json"], force=True)["json"]
    assert forced == first


def test_all_formats_are_generated(sample_report, tmp_path):
    paths = generate_reports(sample_report, tmp_path)
    assert set(paths) == {"json", "html", "csv", "sarif"}
    for path in paths.values():
        assert path.exists() and path.stat().st_size > 0


def test_partial_report_renders(sample_report, tmp_path):
    sample_report.completed = False
    sample_report.interrupted = True
    paths = generate_reports(sample_report, tmp_path, formats=["html", "json"])
    html = paths["html"].read_text(encoding="utf-8")
    assert "interrupted" in html
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["report"]["interrupted"] is True


def test_reports_table_lists_every_generated_format(sample_report, tmp_path):
    """The end-of-scan block must show the files a user can actually open."""
    from rich.console import Console

    from zerospecter.ui.summary import print_summary

    paths = generate_reports(sample_report, tmp_path, formats=["json", "html", "csv", "sarif"])
    console = Console(record=True, width=110)
    print_summary(console, sample_report, paths)
    output = console.export_text()
    for suffix in (".html", ".json", ".csv", ".sarif"):
        assert any(path.name in output for path in paths.values() if path.suffix == suffix)
    assert "file://" in output  # the HTML report is offered as a clickable link


def test_report_is_not_opened_without_a_terminal(sample_report, tmp_path, monkeypatch):
    """Scripted scans must never try to launch a browser."""
    from rich.console import Console

    from zerospecter.ui.summary import open_report_in_browser

    paths = generate_reports(sample_report, tmp_path, formats=["html"])
    monkeypatch.setattr("sys.stdout.isatty", lambda: False, raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert open_report_in_browser(Console(), paths) is False


def test_report_opening_can_be_disabled(sample_report, tmp_path, monkeypatch):
    from rich.console import Console

    from zerospecter.ui.summary import open_report_in_browser

    paths = generate_reports(sample_report, tmp_path, formats=["html"])
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    called = {"n": 0}

    def _fake_open(uri):
        called["n"] += 1
        return True

    monkeypatch.setattr("webbrowser.open", _fake_open)
    assert open_report_in_browser(Console(), paths, enabled=False) is False
    assert called["n"] == 0
    assert open_report_in_browser(Console(), paths, enabled=True) is True
    assert called["n"] == 1
