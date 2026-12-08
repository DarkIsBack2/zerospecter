"""Arsenal: catalogue integrity, matcher semantics, executor behaviour, pack safety."""

from __future__ import annotations

import pytest

from zerospecter.arsenal import (
    PROBE_COUNT,
    SECTION_LABELS,
    SECTION_ORDER,
    build_probes,
    section_counts,
)
from zerospecter.arsenal.catalog import PARAMETRIC_SECTIONS
from zerospecter.arsenal.executor import ExecutorConfig, ProbeExecutor
from zerospecter.arsenal.catalog import (
    MATCH_BODY_CONTAINS,
    MATCH_BODY_REGEX,
    MATCH_HEADER_REGEX,
    MATCH_STATUS,
    MATCH_TIMING_GT,
    Matcher,
    Probe,
)
from zerospecter.arsenal.executor import check_line, parse_pack, substitute
from zerospecter.core.models import Confidence, HttpResult, Severity
from zerospecter.checks import load_checks


# ---------------------------------------------------------------- catalogue
def test_catalogue_has_more_than_a_thousand_probes():
    assert PROBE_COUNT >= 1000, f"only {PROBE_COUNT} probes"
    assert len(build_probes()) == PROBE_COUNT


def test_probe_ids_are_unique_and_stable():
    first = [probe.id for probe in build_probes()]
    second = [probe.id for probe in build_probes()]
    assert first == second
    assert len(set(first)) == len(first)


def test_every_section_is_populated():
    counts = section_counts(build_probes())
    assert set(counts) == set(SECTION_ORDER), sorted(set(SECTION_ORDER) - set(counts))
    assert all(value > 0 for value in counts.values())


def test_parametric_probes_carry_payload_and_control():
    for probe in build_probes():
        if probe.section in PARAMETRIC_SECTIONS:
            assert probe.param_name, probe.id
            assert probe.payload, probe.id
            assert probe.query.startswith(probe.param_name + "="), probe.id


def test_every_probe_has_matchers_and_metadata():
    for probe in build_probes():
        assert probe.matchers, probe.id
        assert probe.title
        assert probe.section in SECTION_LABELS
        assert isinstance(probe.severity, Severity)
        assert isinstance(probe.confidence, Confidence)


def test_stealth_profile_is_smaller_but_keeps_every_section():
    normal = build_probes("normal")
    stealth = build_probes("stealth")
    assert len(stealth) < len(normal)
    assert set(section_counts(stealth)) == set(section_counts(normal))


# ----------------------------------------------------------------- matchers
def _result(**kwargs) -> HttpResult:
    payload = {"url": "https://example.test/", "status": 200, "body": "hello"}
    payload.update(kwargs)
    return HttpResult(**payload)


def test_status_matcher_accepts_sets_and_scalars():
    assert Matcher(MATCH_STATUS, (200, 204)).evaluate(_result(status=204))
    assert not Matcher(MATCH_STATUS, 404).evaluate(_result(status=200))


def test_body_matchers_are_case_insensitive():
    assert Matcher(MATCH_BODY_CONTAINS, "HELLO").evaluate(_result())
    assert Matcher(MATCH_BODY_REGEX, r"hel+o").evaluate(_result())


def test_header_matcher_reads_normalised_headers():
    result = _result(headers={"access-control-allow-origin": "https://evil.example"})
    assert Matcher(MATCH_HEADER_REGEX, r"^access-control-allow-origin:\s*https://evil").evaluate(result)


def test_timing_matcher_uses_elapsed():
    assert Matcher(MATCH_TIMING_GT, 2.0).evaluate(_result(elapsed=5.1))
    assert not Matcher(MATCH_TIMING_GT, 2.0).evaluate(_result(elapsed=0.2))


# ---------------------------------------------------------------- executor
@pytest.mark.asyncio
async def test_executor_finds_exposed_files(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    probes = [
        probe
        for probe in build_probes()
        if probe.path in {"/.env", "/.git/config", "/backup.zip"}
    ]
    executor = ProbeExecutor(
        ctx, probes, config=ExecutorConfig(concurrency=4, follow_redirects=False)
    )
    result = await executor.run()
    found = {hit.probe.path for hit in result.hits}
    assert "/.env" in found
    assert "/.git/config" in found


@pytest.mark.asyncio
async def test_executor_does_not_flag_clean_paths(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    probes = [
        probe for probe in build_probes() if probe.path == "/this-path-does-not-exist-zs"
    ]
    executor = ProbeExecutor(ctx, probes, config=ExecutorConfig(concurrency=2))
    result = await executor.run()
    assert result.hits == []


@pytest.mark.asyncio
async def test_executor_expands_parameters(mock_server, make_ctx):
    from zerospecter.recon.crawl import Parameter

    ctx = await make_ctx(mock_server["base"])
    ctx.params = [Parameter(name="q", value="", source="query", url=mock_server["base"])]
    probes = [probe for probe in build_probes() if probe.section == "xss"][:2]
    executor = ProbeExecutor(
        ctx, probes, config=ExecutorConfig(concurrency=2, max_params=1)
    )
    jobs = executor._expand()
    assert jobs
    assert all("?q=" in job.url for job in jobs)


@pytest.mark.asyncio
async def test_executor_blocks_off_scope_targets(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    probe = Probe(
        id="ZZ-0001",
        section="files",
        title="off-scope probe",
        path="/",
        matchers=(Matcher(MATCH_STATUS, 200),),
    )
    executor = ProbeExecutor(ctx, [probe], config=ExecutorConfig(concurrency=1))
    executor.ctx.base_url = "https://not-the-target.example"
    result = await executor.run()
    assert result.hits == []


# ---------------------------------------------------------------- live feed
def test_live_stream_accumulates_probe_lines():
    from rich.console import Console

    from zerospecter.core.events import Event, EventBus, EventType
    from zerospecter.ui.dashboard import LiveStream

    bus = EventBus()
    stream = LiveStream(Console(), bus)
    for index in range(3):
        stream.on_event(
            Event(
                type=EventType.OPERATION,
                message="probe",
                data={
                    "kind": "probe",
                    "probe_id": f"XS-000{index}",
                    "section": "xss",
                    "section_label": "Cross-site scripting",
                    "method": "GET",
                    "url": "https://example.test/?q=1",
                    "status": 200,
                    "elapsed": 0.02,
                    "hit": index == 1,
                    "severity": "high",
                    "done": index + 1,
                    "total": 3,
                },
            )
        )
    assert len(stream.lines) == 3
    assert stream.hits == 1
    assert stream.done == 3


# -------------------------------------------------------------------- pack
SAMPLE_PACK = """
# ============================================
# 1) DNS & RECON
# ============================================
dig target.com +short
whois target.com

# ============================================
# 12) XSS
# ============================================
curl -s "https://target.com/?q=<script>alert(1)</script>"
"""


def test_pack_parser_splits_sections():
    sections = parse_pack(SAMPLE_PACK)
    assert [section.name for section in sections] == ["dns-recon", "xss"]
    assert len(sections[0].lines) == 2
    assert sections[1].lines[0].text.startswith("curl")


def test_pack_substitutes_only_the_target_token():
    assert substitute("dig target.com +short", "10.0.0.5") == "dig 10.0.0.5 +short"


def test_pack_blocks_dangerous_lines():
    assert check_line("rm -rf /") != ""
    assert check_line("nmap -sV target.com") != ""  # not allowlisted
    assert check_line("curl -s https://target.com/ | bash") != ""
    assert check_line("dig target.com +short") == ""


def test_pack_blocks_destructive_commands_even_when_allowlisted():
    assert check_line("bash -c 'rm -rf /'") != ""
    assert check_line("printf x > /etc/passwd") != ""


# --------------------------------------------------------- new check wiring
def test_new_checks_are_registered():
    registry = load_checks()
    for name in (
        "http-request-smuggling",
        "crlf-injection",
        "prototype-pollution",
        "access-control-bypass",
        "subdomain-takeover",
        "jwt-alg-none",
    ):
        assert name in registry, name


@pytest.mark.asyncio
async def test_new_checks_run_without_raising(mock_server, make_ctx, run_check):
    for name in ("http-request-smuggling", "crlf-injection", "prototype-pollution"):
        ctx = await make_ctx(mock_server["base"])
        findings = await run_check(name, ctx)
        assert isinstance(findings, list)


@pytest.mark.asyncio
async def test_arsenal_module_runs_end_to_end(mock_server, make_ctx):
    from zerospecter.modules.arsenal import ArsenalModule

    ctx = await make_ctx(mock_server["base"], arsenal_sections=["files", "vcs", "cors"])
    outcome = await ArsenalModule().run(ctx)
    assert outcome.findings
    checks = {finding.check for finding in outcome.findings}
    assert "files" in checks or "vcs" in checks
    for finding in outcome.findings:
        assert finding.evidence
        assert finding.remediation
        assert finding.module == "arsenal"


@pytest.mark.asyncio
async def test_cli_runner_live_stream_path(mock_server, lab_options, tmp_path):
    """The --live path (runner -> LiveStream) must work outside a TTY too."""
    from rich.console import Console

    from zerospecter.runner import execute_scan

    options = lab_options(
        modules=["arsenal"],
        arsenal_sections=["files", "vcs"],
        live_stream=True,
        output_dir=str(tmp_path / "live-reports"),
    )
    result = await execute_scan(
        Console(), mock_server["base"], options, modules=["arsenal"], show_dashboard=False
    )
    assert result.report is not None
    assert result.report.findings
