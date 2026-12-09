"""One folder per scan, so the output can be found and read on a phone.

A scan used to drop four files straight into a shared directory. On a desktop
that is fine; on Android it means digging through a hidden home directory. This
module gives every run its own folder, adds a plain ``findings.md`` a person can
read without opening the HTML, and returns the paths the caller prints.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from .. import MAINTAINER, UPSTREAM_AUTHOR, UPSTREAM_GITHUB
from ..config import home_dir, reports_dir
from ..core.models import SEVERITY_ORDER, ScanReport, Severity
from ..core.platform import is_termux
from .formats import sanitise_host

#: One line per severity, used when a finding carries no impact text of its own.
SEVERITY_MEANING: dict[Severity, str] = {
    Severity.CRITICAL: "directly exploitable, act before anything else",
    Severity.HIGH: "serious: exploitable with little effort, fix soon",
    Severity.MEDIUM: "worth fixing: real risk in combination with other issues",
    Severity.LOW: "minor: hardening, not an open door",
    Severity.INFO: "context only, no action required",
}

FORMAT_LABELS = {
    "html": "HTML report (open this in a browser)",
    "json": "JSON (machine readable)",
    "csv": "CSV (spreadsheet)",
    "sarif": "SARIF (CI / code scanning)",
}


def reports_root() -> Path:
    """Where scan folders go on this host.

    On Termux, shared storage is the only place a file manager and a browser can
    both reach, so that is the default when the user has run
    ``termux-setup-storage``. Without it we stay in the app's private home.
    """
    if is_termux():
        shared = Path.home() / "storage" / "downloads"
        if shared.is_dir():
            return shared / "ZeroSpecter"
        return home_dir() / "reports"
    return reports_dir()


def root_for(output_dir: str | Path | None, default: Path | None = None) -> Path:
    """Pick the root for this run's folder.

    ``--output-dir`` wins, but only when the user actually chose it: the settings
    default is the desktop path, and on Termux that must not beat shared storage.
    """
    chosen = Path(output_dir).expanduser() if output_dir else None
    if chosen is not None:
        fallback = Path(default).expanduser() if default else reports_dir()
        try:
            if chosen.resolve() != fallback.resolve():
                return chosen
        except OSError:  # pragma: no cover - unreadable path, trust the user
            return chosen
    return reports_root()


def folder_name(report: ScanReport, moment: datetime | None = None) -> str:
    """``<host>_<yyyy-mm-dd_hhmm>_<scan-id>`` - sorts by date, reads at a glance."""
    stamp = (moment or report.started_at).astimezone()
    host = re.sub(r"[^A-Za-z0-9.-]", "_", sanitise_host(report.target)) or "target"
    return f"{host}_{stamp:%Y-%m-%d_%H%M}_{report.scan_id[:6]}"


def scan_folder(root: Path | str, report: ScanReport, force: bool = False) -> Path:
    """The folder for this scan; a second run in the same minute gets a suffix."""
    base = Path(root).expanduser() / folder_name(report)
    if force or not base.exists():
        return base
    for index in range(2, 100):
        candidate = base.with_name(f"{base.name}-{index}")
        if not candidate.exists():
            return candidate
    return base.with_name(f"{base.name}-{len(report.scan_id)}")


def _first_line(text: str, limit: int = 220) -> str:
    line = " ".join((text or "").split())
    if not line:
        return ""
    return line if len(line) <= limit else line[: limit - 1].rstrip() + "…"


def _when(report: ScanReport) -> str:
    started = report.started_at.astimezone()
    zone = started.tzname() or started.strftime("%Z")
    return f"{started:%Y-%m-%d %H:%M}" + (f" ({zone})" if zone else "")


def _duration(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, rest = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {rest:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def _status_line(report: ScanReport) -> str:
    if report.completed:
        return "completed"
    if report.interrupted:
        return (
            "**partial** - the run was interrupted before it finished. Everything "
            "found up to that point is in this folder; modules that did not run are "
            "listed below."
        )
    return "**partial** - the run stopped early. Everything found up to that point is here."


def render_findings_md(report: ScanReport) -> str:
    """A readable findings summary: what was found, where, and what it means."""
    lines: list[str] = []
    host = sanitise_host(report.target)
    lines.append(f"# ZeroSpecter findings - {host}")
    lines.append("")
    lines.append(f"- **Target:** {report.target}")
    lines.append(f"- **Started:** {_when(report)}")
    lines.append(f"- **Duration:** {_duration(report.duration_seconds)}")
    lines.append(
        f"- **Requests:** {report.stats.requests:,}  ·  **Received:** "
        f"{report.stats.bytes_received / 1024:.1f} KiB"
    )
    lines.append(
        f"- **Answers:** {report.stats.refused:,} refused (4xx/5xx)  ·  "
        f"**Network dropped:** {report.stats.errors:,}"
        + (f" after {report.stats.retries:,} retries" if report.stats.retries else "")
        + (f"  ·  **From cache:** {report.stats.cached:,}" if report.stats.cached else "")
    )
    lines.append(f"- **Result:** {_status_line(report)}")
    ran = [entry.module for entry in report.coverage if not entry.reason]
    skipped = [entry for entry in report.coverage if entry.reason]
    lines.append(
        f"- **Modules:** {len(ran)}/{len(report.coverage)} ran"
        + (f" ({', '.join(ran)})" if ran else "")
    )
    not_reached = _not_reached(report)
    if not_reached:
        lines.append(f"- **Not reached:** {', '.join(not_reached)}")
    counts = ", ".join(
        f"{report.severity_counts.get(severity.value, 0)} {severity.value}"
        for severity in SEVERITY_ORDER
    )
    lines.append(f"- **Findings:** {len(report.findings)} ({counts})")
    lines.append(f"- **Scan id:** `{report.scan_id}`  ·  ZeroSpecter {report.version}")
    lines.append(f"- **Maintained by:** {MAINTAINER}")
    lines.append(
        f"- **Based on:** ZeroSpecter by {UPSTREAM_AUTHOR} - {UPSTREAM_GITHUB} (MIT)"
    )
    lines.append("")

    if not report.findings:
        lines.extend(_clean_section(report, ran, skipped))
    else:
        for severity in SEVERITY_ORDER:
            group = [f for f in report.sorted_findings() if f.severity == severity]
            if not group:
                continue
            lines.append(f"## {severity.value.upper()} ({len(group)})")
            lines.append("")
            for finding in group:
                lines.extend(_finding_block(finding))
            lines.append("")

    if skipped or not_reached:
        lines.append("## What was not tested")
        lines.append("")
        for entry in skipped:
            lines.append(f"- `{entry.module}` - {entry.reason}")
        if not_reached:
            lines.append(
                "- " + ", ".join(f"`{name}`" for name in not_reached)
                + " - the run stopped before these modules started"
            )
        lines.append("")

    notes = [note.strip() for note in report.notes if note.strip()]
    if notes:
        lines.append("## Notes from the run")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(
        f"Generated by ZeroSpecter {report.version} ({MAINTAINER}), based on ZeroSpecter by "
        f"{UPSTREAM_AUTHOR} ({UPSTREAM_GITHUB}, MIT). Findings describe what the scanner observed; a "
        "clean run is not proof that the target is safe, only that nothing matched "
        "the checks that ran."
    )
    lines.append("")
    return "\n".join(lines)


def _not_reached(report: ScanReport) -> list[str]:
    """Modules the run was asked for but never started (partial runs only)."""
    if report.completed:
        return []
    requested = report.config_snapshot.get("modules") if report.config_snapshot else None
    if not isinstance(requested, list):
        return []
    covered = {entry.module for entry in report.coverage}
    return [name for name in requested if isinstance(name, str) and name not in covered]


def _finding_block(finding) -> list[str]:
    meaning = _first_line(finding.impact) or SEVERITY_MEANING.get(finding.severity, "")
    block = [
        f"### {finding.title}",
        "",
        f"- **Check:** `{finding.check}`",
        f"- **Where:** `{finding.method} {finding.endpoint}`",
    ]
    if meaning:
        block.append(f"- **What it means:** {meaning}")
    if finding.cwe:
        block.append(f"- **CWE:** {finding.cwe}")
    evidence = _first_line(finding.evidence)
    if evidence:
        block.append(f"- **Evidence:** `{evidence}`")
    remediation = _first_line(finding.remediation)
    if remediation:
        block.append(f"- **Fix:** {remediation}")
    block.append("")
    return block


def _clean_section(report: ScanReport, ran: list[str], skipped: list[tuple]) -> list[str]:
    """Say plainly that nothing was found, and why that is not luck."""
    checks = len({finding.check for finding in report.findings})
    lines = ["## No findings", ""]
    lines.append(
        f"The scan completed and nothing matched. That is a result, not an empty "
        f"file: {report.stats.requests:,} requests went out across "
        f"{len(ran)} module(s) and every check that ran came back clean."
    )
    lines.append("")
    lines.append(f"- Modules that ran: {', '.join(ran) if ran else 'none'}")
    lines.append(f"- Requests sent: {report.stats.requests:,}")
    lines.append(f"- Time: {_duration(report.duration_seconds)}")
    if report.stats.errors:
        lines.append(
            f"- Network: {report.stats.errors} request(s) were dropped after retries "
            f"({report.stats.timeouts} of them timeouts). A run with dropped requests "
            f"can hide problems rather than prove absence."
        )
    else:
        lines.append(
            "- Network: every request got an answer; nothing was dropped after retries."
        )
    if report.stats.refused:
        lines.append(
            f"- Refused: {report.stats.refused} answer(s) were 4xx/5xx - the target "
            f"answering \"no\" (missing paths, forbidden pages), not a network fault."
        )
    if skipped:
        lines.append(
            "- Not tested: " + ", ".join(f"{entry.module} ({entry.reason})" for entry in skipped)
        )
    lines.extend(
        [
            "",
            "A clean result means these checks found nothing. It does not prove the "
            "target is free of vulnerabilities: untested modules, unauthenticated "
            "pages and business-logic flaws stay outside what a scanner can see.",
            "",
        ]
    )
    return lines


def write_bundle(
    report: ScanReport,
    root: Path | str,
    formats: list[str] | None = None,
    force: bool = False,
) -> dict[str, Path]:
    """Write every format plus ``findings.md`` into one folder for this scan.

    Returns ``{format: path}`` with ``dir`` and ``findings_md`` added, so the
    caller can print the folder without rebuilding the name.
    """
    from . import generate_reports  # local import: report/__init__ imports this module

    folder = scan_folder(root, report, force=force)
    folder.mkdir(parents=True, exist_ok=True)
    paths = generate_reports(report, folder, formats=formats, force=force)
    findings_path = folder / "findings.md"
    findings_path.write_text(render_findings_md(report), encoding="utf-8")
    paths["findings_md"] = findings_path
    paths["dir"] = folder
    return paths


def file_uri(path: Path | str) -> str:
    """A ``file://`` link any Android browser can open."""
    try:
        return Path(path).expanduser().resolve().as_uri()
    except (OSError, ValueError):  # pragma: no cover - defensive
        return str(path)


__all__ = [
    "FORMAT_LABELS",
    "SEVERITY_MEANING",
    "file_uri",
    "folder_name",
    "render_findings_md",
    "reports_root",
    "root_for",
    "scan_folder",
    "write_bundle",
]
