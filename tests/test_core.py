"""engine, HTTP client, scope, soft-404, redaction

Merged from test_core.py, test_engine.py, test_http.py, test_scope.py, test_soft404.py, test_redaction.py, test_config.py, test_registry_history.py, test_plugin_robustness.py, test_catalog.py, test_first_run.py so the suite stays a handful of files; every test is unchanged.
"""

from __future__ import annotations

import asyncio
import time
import pytest
from zerospecter.core.net import CancellationToken, ScanCancelled
from zerospecter.core.models import Confidence, Finding, HttpResult, ScanReport, Severity
from zerospecter.core.net import RateLimiter
import json
from zerospecter.core.net import CancellationToken
from zerospecter.core.runtime import ScanEngine, build_report, create_context
from zerospecter.modules import MODULES
from zerospecter.core.net import AsyncHttpClient, HttpConfig, ResponseDeduper
from zerospecter.core.scope import Scope
from zerospecter.core.state import ScanState
from zerospecter.core.scope import Scope, classify_ip, join_url, normalize_target, origin
from zerospecter.core.net import AsyncHttpClient, HttpConfig
from zerospecter.core.net import Soft404Detector
from zerospecter.core.redaction import REDACTED, redact, redact_evidence, redact_value
import yaml
from zerospecter.config import Settings, config_path, default_settings, ensure_dirs, load_settings, save_settings, write_default_config
from zerospecter.checks import BaseCheck, CheckMeta, load_checks, register
from zerospecter.checks import registry as registry_module
from zerospecter.core.models import Severity
from zerospecter.config import HistoryStore
import importlib
import pkgutil
from zerospecter.catalog import CHECK_INFO, MODULE_ORDER, MODULE_SPECS, coverage_by_category, plan_modules
from zerospecter.checks import list_check_metadata, load_checks
from zerospecter.core.runtime import ScanOptions
from zerospecter.core.runtime import ScanEngine
from zerospecter.modules import MODULES, resolve_modules
from zerospecter.config import config_path, ensure_dirs, write_default_config


# -------------------------------------------------------------------------
# merged from test_core.py - engine, HTTP client, scope, soft-404, redaction
# -------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_limiter_paces_requests():
    limiter = RateLimiter(rate=20, burst=1)
    started = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
    elapsed = time.monotonic() - started
    assert elapsed >= 0.15
    assert elapsed < 2.0
    assert limiter.acquired == 5


def test_throttle_lowers_the_rate():
    limiter = RateLimiter(rate=50)
    limiter.record_throttle(pause_seconds=0.0)
    assert limiter.effective_rate < 50
    assert limiter.throttle_events == 1


def test_recovery_restores_the_rate():
    limiter = RateLimiter(rate=40)
    limiter.record_throttle(pause_seconds=0.0)
    lowered = limiter.effective_rate
    for _ in range(200):
        limiter.record_success()
    assert limiter.effective_rate > lowered
    assert limiter.effective_rate <= 40


@pytest.mark.asyncio
async def test_cancellation_token():
    token = CancellationToken()
    assert token.is_cancelled is False
    token.cancel("unit test")
    assert token.is_cancelled is True
    assert token.reason == "unit test"
    with pytest.raises(ScanCancelled):
        token.raise_if_cancelled()


@pytest.mark.asyncio
async def test_sleep_aborts_on_cancel():
    token = CancellationToken()

    async def canceller():
        await asyncio.sleep(0.05)
        token.cancel()

    asyncio.create_task(canceller())
    with pytest.raises(ScanCancelled):
        await token.sleep(5.0)


def test_finding_id_is_stable_and_unique():
    first = Finding(
        title="Missing CSP",
        severity=Severity.MEDIUM,
        confidence=Confidence.CERTAIN,
        module="vuln",
        check="security-headers",
        endpoint="http://127.0.0.1/",
    )
    second = Finding(
        title="Missing CSP",
        severity=Severity.MEDIUM,
        confidence=Confidence.CERTAIN,
        module="vuln",
        check="security-headers",
        endpoint="http://127.0.0.1/",
    )
    third = Finding(
        title="Missing CSP",
        severity=Severity.MEDIUM,
        confidence=Confidence.CERTAIN,
        module="vuln",
        check="security-headers",
        endpoint="http://127.0.0.1/other",
    )
    assert first.id == second.id
    assert len(first.id) == 16
    assert first.id != third.id


def test_severity_ordering():
    severities = [Severity.INFO, Severity.CRITICAL, Severity.MEDIUM, Severity.HIGH, Severity.LOW]
    ordered = sorted(severities, key=lambda item: item.rank)
    assert [item.value for item in ordered] == ["critical", "high", "medium", "low", "info"]


def test_report_recount_and_duration():
    report = ScanReport(target="http://127.0.0.1/")
    report.findings = [
        Finding(
            title="a",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            module="vuln",
            check="c",
            endpoint="http://127.0.0.1/",
        ),
        Finding(
            title="b",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            module="files",
            check="d",
            endpoint="http://127.0.0.1/.env",
        ),
    ]
    report.recount()
    assert report.severity_counts["high"] == 1
    assert report.severity_counts["info"] == 1
    assert report.severity_counts["critical"] == 0
    assert report.duration_seconds >= 0
    assert [finding.title for finding in report.sorted_findings()] == ["a", "b"]


def test_http_result_helpers():
    result = HttpResult(
        url="http://127.0.0.1/",
        status=200,
        headers={"content-type": "text/html", "server": "nginx"},
        body="hello   world",
        body_length=13,
    )
    assert result.ok is True
    assert result.header("SERVER") == "nginx"
    assert result.short_body(5) == "hello"
    assert result.is_redirect is False
    failure = HttpResult(url="http://127.0.0.1/", error="timeout", error_kind="timeout")
    assert failure.ok is False


# -------------------------------------------------------------------------
# merged from test_engine.py - scan engine
# -------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_scan_runs_modules_and_builds_report(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["files", "dirs", "vuln"])
    report = await engine.run()

    assert report.completed is True
    assert report.interrupted is False
    assert report.findings
    assert report.stats.requests > 0
    assert {module.module for module in report.modules} == {"files", "dirs", "vuln"}
    assert all(module.status.value == "completed" for module in report.modules)
    assert sum(report.severity_counts.values()) == len(report.findings)


@pytest.mark.asyncio
async def test_report_findings_are_deduplicated(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["vuln"])
    report = await engine.run()
    ids = [finding.id for finding in report.findings]
    assert len(ids) == len(set(ids))


@pytest.mark.asyncio
async def test_module_failure_is_isolated(mock_server, make_ctx, monkeypatch):
    ctx = await make_ctx(mock_server["base"])

    class BrokenFiles(MODULES["files"]):
        async def run(self, ctx):  # noqa: ANN001
            raise RuntimeError("simulated module failure")

    monkeypatch.setitem(MODULES, "files", BrokenFiles)
    engine = ScanEngine(ctx, modules=["files", "vuln"])
    report = await engine.run()

    statuses = {module.module: module.status.value for module in report.modules}
    assert statuses["files"] == "failed"
    assert statuses["vuln"] == "completed"
    assert report.completed is True
    assert any("simulated module failure" in note for note in report.notes)


@pytest.mark.asyncio
async def test_cancellation_produces_a_partial_report(mock_server, lab_options):
    token = CancellationToken()
    token.cancel("test cancellation")
    ctx = await create_context(mock_server["base"], lab_options(), cancel=token)
    try:
        engine = ScanEngine(ctx, modules=["files"])
        report = await engine.run()
    finally:
        await ctx.http.close()

    assert report.interrupted is True
    assert report.completed is False
    assert report.finished_at is not None


@pytest.mark.asyncio
async def test_checkpoint_is_written_and_cleared(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["vuln"])
    checkpoint = engine.checkpoint_path()
    await engine.run()
    assert not checkpoint.exists()


@pytest.mark.asyncio
async def test_resume_skips_completed_modules(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["files", "vuln"], resume=True)
    checkpoint = engine.checkpoint_path()
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    checkpoint.write_text(
        json.dumps({"target": ctx.base_url, "completed": ["files"]}), encoding="utf-8"
    )

    report = await engine.run()
    assert [module.module for module in report.modules] == ["vuln"]
    assert any("Resumed scan" in note for note in report.notes)
    assert not checkpoint.exists()


def test_build_report_marks_interruption():
    from zerospecter.core.runtime import ScanOptions
    from zerospecter.core.events import EventBus
    from zerospecter.core.net import AsyncHttpClient, HttpConfig
    from zerospecter.core.net import RateLimiter
    from zerospecter.core.scope import Scope
    from zerospecter.core.state import ScanState

    scope = Scope.for_target("http://127.0.0.1:9", lab_mode=True)
    state = ScanState("http://127.0.0.1:9/")
    client = AsyncHttpClient(scope, RateLimiter(10), HttpConfig(), state)
    ctx = __import__("zerospecter.core.runtime", fromlist=["ScanContext"]).ScanContext(
        target="http://127.0.0.1:9/",
        scope=scope,
        http=client,
        state=state,
        bus=EventBus(),
        cancel=CancellationToken(),
        options=ScanOptions(lab_mode=True),
    )
    report = build_report(ctx, completed=False, interrupted=True)
    assert report.interrupted is True
    assert report.completed is False


# -------------------------------------------------------------------------
# merged from test_http.py - async HTTP client
# -------------------------------------------------------------------------

async def build_client(base: str, **config_overrides):
    scope = Scope.for_target(base, lab_mode=True, verify_resolved=False)
    limiter = RateLimiter(1000)
    state = ScanState(base)
    config = HttpConfig(timeout=3.0, retries=1, max_body=100_000)
    for key, value in config_overrides.items():
        setattr(config, key, value)
    client = AsyncHttpClient(scope, limiter, config, state)
    await client.start()
    return client, state, scope


@pytest.mark.asyncio
async def test_get_returns_normalised_result(mock_server):
    client, state, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/")
        assert result.status == 200
        assert "Mock application" in result.body
        assert result.header("x-powered-by") == "PHP/7.4.3"
        assert result.error is None
        assert state.stats.requests >= 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_set_cookie_headers_are_preserved(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/")
        assert "sessionid=" in result.headers["set-cookie"]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_response_size_limit_truncates(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/big", max_body=1000)
        assert result.status == 200
        assert result.truncated is True
        assert result.body_length <= 1001
        assert len(result.body) <= 1001
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_timeout_is_counted(mock_server):
    client, state, _ = await build_client(mock_server["base"], timeout=0.3, retries=0)
    try:
        result = await client.get(mock_server["base"] + "/slow")
        assert result.error_kind == "timeout"
        assert state.stats.timeouts >= 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_transient_failures_are_retried(mock_server):
    client, state, _ = await build_client(mock_server["base"], retries=2)
    try:
        result = await client.get(mock_server["base"] + "/flaky")
        assert result.status == 200
        assert state.stats.retries >= 1
        assert result.attempts >= 2
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_out_of_scope_url_is_blocked_before_connecting(mock_server):
    client, state, _ = await build_client(mock_server["base"])
    try:
        result = await client.get("http://example.com/")
        assert result.error is not None
        assert "blocked by scope" in result.error
        assert state.blocked_requests == 1
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_in_scope_redirect_is_followed(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/redirect?url=/api/v1/")
        assert result.status == 200
        assert result.redirect_chain
        assert result.final_url.endswith("/api/v1/")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_out_of_scope_redirect_is_blocked(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/redirect?url=http://evil.test/steal")
        assert result.error is not None
        assert "redirect blocked" in result.error
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_redirect_not_followed_when_disabled(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        result = await client.get(mock_server["base"] + "/redirect?url=/api/v1/", allow_redirects=False)
        assert result.status == 302
        assert result.header("location") == "/api/v1/"
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_request_budget_is_enforced(mock_server):
    from zerospecter.core.net import BudgetExceeded

    client, _, _ = await build_client(mock_server["base"], max_requests=1)
    try:
        await client.get(mock_server["base"] + "/")
        with pytest.raises(BudgetExceeded):
            await client.get(mock_server["base"] + "/api/v1/")
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_deduper_detects_identical_responses(mock_server):
    client, _, _ = await build_client(mock_server["base"])
    try:
        first = await client.get(mock_server["base"] + "/api/v1/")
        second = await client.get(mock_server["base"] + "/api/v1/")
        assert client.deduper.is_duplicate(first) is False
        assert client.deduper.is_duplicate(second) is True
    finally:
        await client.close()


def test_deduper_fingerprint_is_stable(mock_server=None):
    from zerospecter.core.models import HttpResult

    left = HttpResult(url="http://x/", status=200, body="abc", body_length=3, content_type="text/html")
    right = HttpResult(url="http://y/", status=200, body="abc", body_length=3, content_type="text/html")
    deduper = ResponseDeduper()
    assert deduper.fingerprint(left) == deduper.fingerprint(right)


# -------------------------------------------------------------------------
# merged from test_scope.py - scope enforcement
# -------------------------------------------------------------------------

def test_normalize_target_adds_scheme():
    assert normalize_target("example.com") == "https://example.com/"
    assert normalize_target("example.com/path?q=1") == "https://example.com/path?q=1"
    assert normalize_target("http://example.com") == "http://example.com/"


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com", "https://"])
def test_normalize_target_rejects_invalid(bad):
    with pytest.raises(ValueError):
        normalize_target(bad)


def test_url_helpers():
    assert origin("https://example.com/a/b?c=1") == "https://example.com"
    assert join_url("https://example.com/app", "x") == "https://example.com/app/x"
    assert join_url("https://example.com/app/", "/x") == "https://example.com/app/x"
    assert join_url("https://example.com", "https://other.test/y") == "https://other.test/y"


def test_classify_ip():
    assert classify_ip("127.0.0.1") == "loopback"
    assert classify_ip("10.0.0.5") == "private"
    assert classify_ip("169.254.169.254") == "metadata"
    assert classify_ip("8.8.8.8") == "public"
    assert classify_ip("not-an-ip") == "invalid"


def test_host_outside_scope_is_blocked():
    scope = Scope.for_target("https://example.com")
    assert scope.check_url("https://example.com/admin").allowed
    blocked = scope.check_url("https://evil.test/admin")
    assert not blocked.allowed
    assert "outside the configured scope" in blocked.reason


def test_subdomains_only_when_enabled():
    strict = Scope.for_target("https://example.com")
    assert not strict.check_url("https://api.example.com/").allowed
    loose = Scope.for_target("https://example.com", include_subdomains=True)
    assert loose.check_url("https://api.example.com/").allowed
    assert not loose.check_url("https://example.com.evil.test/").allowed


def test_private_targets_blocked_without_lab_mode():
    scope = Scope.for_target("http://127.0.0.1:8000")
    decision = scope.check_url("http://127.0.0.1:8000/")
    assert not decision.allowed
    assert "lab mode" in decision.reason


def test_private_targets_allowed_in_lab_mode():
    scope = Scope.for_target("http://127.0.0.1:8000", lab_mode=True)
    assert scope.check_url("http://127.0.0.1:8000/").allowed


def test_metadata_endpoint_never_allowed_even_in_lab_mode():
    scope = Scope.for_target("http://169.254.169.254/", lab_mode=True)
    scope.add_host("169.254.169.254")
    decision = scope.check_url("http://169.254.169.254/latest/meta-data/")
    assert not decision.allowed
    assert "metadata" in decision.reason


def test_scheme_and_port_validation():
    scope = Scope.for_target("https://example.com")
    assert not scope.check_url("file:///etc/passwd").allowed
    assert not scope.check_url("https://example.com:99999/").allowed


@pytest.mark.asyncio
async def test_ensure_allowed_blocks_private_resolution(monkeypatch):
    scope = Scope.for_target("https://example.com", verify_resolved=True)

    async def fake_resolve(host, port=443):
        return ["10.1.2.3"]

    monkeypatch.setattr(scope, "resolve", fake_resolve)
    decision = await scope.ensure_allowed("https://example.com/")
    assert not decision.allowed
    assert "resolves to" in decision.reason
    assert scope.blocked_events


@pytest.mark.asyncio
async def test_ensure_allowed_accepts_public_resolution(monkeypatch):
    scope = Scope.for_target("https://example.com", verify_resolved=True)

    async def fake_resolve(host, port=443):
        return ["93.184.216.34"]

    monkeypatch.setattr(scope, "resolve", fake_resolve)
    assert (await scope.ensure_allowed("https://example.com/")).allowed


@pytest.mark.asyncio
async def test_ensure_allowed_skips_resolution_in_lab_mode():
    scope = Scope.for_target("http://127.0.0.1:1234", lab_mode=True, verify_resolved=False)
    assert (await scope.ensure_allowed("http://127.0.0.1:1234/")).allowed


# -------------------------------------------------------------------------
# merged from test_soft404.py - soft-404 detection
# -------------------------------------------------------------------------

async def client_for(base: str):
    scope = Scope.for_target(base, lab_mode=True, verify_resolved=False)
    client = AsyncHttpClient(scope, RateLimiter(1000), HttpConfig(timeout=3.0, retries=0), ScanState(base))
    await client.start()
    return client


@pytest.mark.asyncio
async def test_catch_all_host_is_calibrated_and_flagged(catch_all_server):
    base = catch_all_server["base"]
    client = await client_for(base)
    try:
        detector = Soft404Detector(client, base, samples=3)
        baseline = await detector.calibrate()
        assert baseline.calibrated is True
        assert 200 in baseline.statuses
        assert baseline.uniform is True

        probe = await client.get(base + "/does-not-exist-12345")
        verdict = detector.evaluate(probe)
        assert verdict.is_soft is True
        assert "catch-all" in verdict.reason or verdict.similarity > 0.9
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_real_404_is_detected(mock_server):
    base = mock_server["base"]
    client = await client_for(base)
    try:
        detector = Soft404Detector(client, base, samples=2)
        await detector.calibrate()
        missing = await client.get(base + "/definitely-not-here")
        assert missing.status == 404
        verdict = detector.evaluate(missing)
        assert verdict.is_soft is True
        assert "404" in verdict.reason
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_real_content_is_not_flagged(mock_server):
    base = mock_server["base"]
    client = await client_for(base)
    try:
        detector = Soft404Detector(client, base, samples=2)
        await detector.calibrate()
        real = await client.get(base + "/api/v1/")
        assert detector.evaluate(real).is_soft is False
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_uncalibrated_detector_never_guesses(mock_server):
    base = mock_server["base"]
    client = await client_for(base)
    try:
        detector = Soft404Detector(client, base)
        result = await client.get(base + "/api/v1/")
        verdict = detector.evaluate(result)
        assert verdict.is_soft is False
        assert "baseline unavailable" in verdict.reason
    finally:
        await client.close()


# -------------------------------------------------------------------------
# merged from test_redaction.py - secret redaction
# -------------------------------------------------------------------------

SECRETS = [
    "DB_PASSWORD=hunter2secret",
    "api_key: sk-abcdefghijklmnopqrstuvwx",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefg",
    "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "aws AKIAIOSFODNN7EXAMPLE",
    "mongodb://admin:supersecret@db.internal:27017/app",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
]


@pytest.mark.parametrize("text", SECRETS)
def test_secrets_are_redacted(text):
    output = redact(text)
    assert REDACTED in output
    for fragment in ("hunter2secret", "supersecret", "sk-abcdefghijklmnopqrstuvwx", "MIIEowIBAAKCAQEA"):
        assert fragment not in output


def test_non_secret_text_is_untouched():
    text = "GET /admin/index.php returned 200 with 4213 bytes"
    assert redact(text) == text


def test_evidence_is_truncated_and_collapsed():
    evidence = "line one\n\nline two " + "x" * 1000
    output = redact_evidence(evidence, limit=120)
    assert "\n" not in output
    assert output.endswith("[truncated]")
    assert len(output) < 200


def test_redact_value_recurses_into_structures():
    payload = {
        "password": "supersecret",
        "nested": {"api_key": "sk-abcdefghijklmnopqrstuvwx"},
        "list": ["token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"],
        "safe": "plain",
    }
    cleaned = redact_value(payload)
    assert cleaned["safe"] == "plain"
    assert "supersecret" not in str(cleaned)
    assert REDACTED in cleaned["password"]


def test_empty_input():
    assert redact("") == ""
    assert redact_evidence("") == ""


# -------------------------------------------------------------------------
# merged from test_config.py - configuration
# -------------------------------------------------------------------------

def test_ensure_dirs_creates_tree(isolated_home):
    paths = ensure_dirs()
    assert paths["home"] == isolated_home
    assert paths["reports"].is_dir()
    assert paths["logs"].is_dir()
    assert paths["wordlists"].is_dir()


def test_default_config_is_created_once(isolated_home):
    path = write_default_config()
    assert path.exists()
    assert path == config_path()
    path.write_text("threads: 3\n", encoding="utf-8")
    write_default_config()
    assert load_settings().threads == 3


def test_roundtrip(isolated_home):
    settings = default_settings()
    settings.threads = 42
    settings.rate = 12.5
    saved = save_settings(settings)
    assert saved.exists()
    loaded = load_settings()
    assert loaded.threads == 42
    assert loaded.rate == 12.5
    assert loaded.user_agent == settings.user_agent


def test_deep_merge_keeps_defaults(isolated_home):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump({"threads": 5, "ui": {"no_color": True}}), encoding="utf-8"
    )
    settings = load_settings()
    assert settings.threads == 5
    assert settings.ui.no_color is True
    assert settings.ui.ascii_only is False
    assert settings.rate == 25.0


def test_malformed_yaml_falls_back_to_defaults(isolated_home):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("::: this is not yaml :::\n", encoding="utf-8")
    settings = load_settings()
    assert settings.threads == 20


def test_invalid_values_fall_back(isolated_home):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("threads: not-a-number\n", encoding="utf-8")
    assert load_settings().threads == 20


def test_alternative_config_path(isolated_home, tmp_path):
    custom = tmp_path / "custom.yaml"
    save_settings(Settings(threads=7), custom)
    assert load_settings(custom).threads == 7
    assert load_settings().threads == 20  # default path untouched


@pytest.mark.parametrize("field", ["threads", "timeout", "rate", "depth", "ports", "wordlist_tier"])
def test_expected_fields_exist(field):
    assert field in Settings.model_fields


# -------------------------------------------------------------------------
# merged from test_registry_history.py - check registry and history
# -------------------------------------------------------------------------

class _DummyCheck(BaseCheck):
    meta = CheckMeta(
        name="unit-test-dummy",
        title="Unit test dummy check",
        severity=Severity.INFO,
        remediation="Nothing to do.",
    )

    async def run(self) -> list:
        return []


def test_register_adds_a_check():
    try:
        register(_DummyCheck)
        assert "unit-test-dummy" in load_checks()
    finally:
        registry_module._REGISTRY.pop("unit-test-dummy", None)


def test_duplicate_registration_is_rejected():
    class Duplicate(BaseCheck):
        meta = CheckMeta(name="security-headers", title="Duplicate", remediation="x")

        async def run(self) -> list:
            return []

    with pytest.raises(ValueError):
        register(Duplicate)


def test_registration_requires_metadata():
    class NoMeta(BaseCheck):
        async def run(self) -> list:
            return []

    with pytest.raises(TypeError):
        register(NoMeta)


def test_all_checks_expose_required_metadata():
    for name, check_cls in load_checks().items():
        meta = check_cls.meta
        assert meta.name == name
        assert meta.title
        assert meta.remediation
        assert isinstance(meta.severity, Severity)
        assert meta.category


def test_history_roundtrip(sample_report, isolated_home):
    with HistoryStore() as store:
        store.record(sample_report, "/tmp/report.json")
        scans = store.list_scans()
        assert len(scans) == 1
        entry = scans[0]
        assert entry.scan_id == "testscan0001"
        assert entry.target == sample_report.target
        assert entry.critical == 1
        assert entry.findings == 2
        assert entry.completed is True
        assert store.get("testscan0001")["target"] == sample_report.target
        assert store.count() == 1


def test_history_survives_reopen(sample_report, isolated_home):
    with HistoryStore() as store:
        store.record(sample_report)
    with HistoryStore() as reopened:
        assert reopened.count() == 1


# -------------------------------------------------------------------------
# merged from test_plugin_robustness.py - plugin isolation
# -------------------------------------------------------------------------

class _FakeModuleInfo:
    name = "broken_plugin"


def test_broken_check_module_is_skipped_and_reported(monkeypatch):
    real_iter = pkgutil.iter_modules
    real_import = importlib.import_module

    def fake_iter(paths):  # noqa: ANN001
        yield from real_iter(paths)
        yield _FakeModuleInfo()

    def fake_import(name, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        if name.endswith("broken_plugin"):
            raise ImportError("cannot import name 'register' from 'zerospecter.checks.base'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(registry_module.pkgutil, "iter_modules", fake_iter)
    monkeypatch.setattr(registry_module.importlib, "import_module", fake_import)
    monkeypatch.setattr(registry_module, "_LOADED", False)

    try:
        registry = registry_module.load_checks(force=True)
        failures = registry_module.load_failures()

        assert "broken_plugin" in failures
        assert "ImportError" in failures["broken_plugin"]
        # the shipped checks are still available
        assert len(registry) >= 15
        assert "security-headers" in registry
        assert "broken_plugin" not in registry
    finally:
        monkeypatch.undo()
        registry_module._LOADED = False
        registry_module._LOAD_FAILURES.clear()
        registry_module.load_checks(force=True)


def test_release_has_no_load_failures():
    registry = registry_module.load_checks(force=True)
    assert registry_module.load_failures() == {}
    assert len(registry) >= 15


# -------------------------------------------------------------------------
# merged from test_catalog.py - catalog completeness and planning
# -------------------------------------------------------------------------

def test_every_registered_check_has_catalog_metadata():
    registry = load_checks()
    missing = sorted(set(registry) - set(CHECK_INFO))
    assert missing == [], f"checks without catalog metadata: {missing}"


def test_every_module_has_a_spec():
    assert set(MODULES) == set(MODULE_SPECS)
    assert tuple(MODULES) == MODULE_ORDER
    for spec in MODULE_SPECS.values():
        assert spec.module_id.startswith("ZS-MOD-")
        assert spec.scan_type in {"passive", "active", "source"}
        assert spec.impact in {"none", "low", "medium"}
        assert spec.title


def test_check_metadata_is_enriched_from_catalog():
    for meta in list_check_metadata():
        info = CHECK_INFO[meta.name]
        assert meta.cwe == info.cwe
        assert meta.cvss == info.cvss
        assert meta.scan_type == info.scan_type
        assert meta.impact == info.impact


def test_catalog_covers_the_expected_categories():
    grouped = coverage_by_category()
    for category in (
        "injection", "configuration", "session", "authentication",
        "authorisation", "validation", "disclosure", "exposure", "transport",
    ):
        assert category in grouped, f"no checks in category {category}"
        assert grouped[category]


def test_plan_selects_everything_with_a_source_tree():
    plan = plan_modules(list(MODULE_ORDER), ScanOptions(source_path="/tmp"))
    assert plan.selected == list(MODULE_ORDER)
    assert plan.skipped == []


def test_plan_skips_source_modules_without_a_tree():
    plan = plan_modules(list(MODULE_ORDER), ScanOptions())
    assert "code" not in plan.selected
    assert "deps" not in plan.selected
    assert "infra" in plan.selected
    reasons = dict(plan.skipped)
    assert "--source" in reasons["code"]
    assert "--source" in reasons["deps"]


def test_plan_respects_an_explicit_subset():
    plan = plan_modules(["vuln", "files"], ScanOptions())
    assert plan.selected == ["files", "vuln"]


def test_resolve_modules_expands_all():
    assert resolve_modules("all") == list(MODULE_ORDER)
    assert resolve_modules("vuln") == ["vuln"]
    with pytest.raises(ValueError):
        resolve_modules("nope")


@pytest.mark.asyncio
async def test_engine_reports_skipped_modules_with_reasons(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["vuln", "code"])
    report = await engine.run()

    coverage = {entry.module: entry for entry in report.coverage}
    assert coverage["code"].status.value == "skipped"
    assert "--source" in coverage["code"].reason
    assert coverage["vuln"].status.value == "completed"
    assert any("module code skipped" in note for note in report.notes)
    assert "code" in report.skipped_modules
    assert "vuln" in report.executed_modules


@pytest.mark.asyncio
async def test_coverage_lists_every_requested_module(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    engine = ScanEngine(ctx, modules=["files", "deps"])
    report = await engine.run()
    modules = {entry.module for entry in report.coverage}
    assert modules == {"files", "deps"}
    for entry in report.coverage:
        assert entry.module_id
        assert entry.title


@pytest.mark.asyncio
async def test_tech_module_skips_when_nothing_is_fingerprinted(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    from zerospecter.modules.tech import TechnologyProbeModule

    outcome = await TechnologyProbeModule().run(ctx)
    assert outcome.findings == []
    assert "tech" in ctx.skip_reasons
    assert "no technology" in ctx.skip_reasons["tech"]


@pytest.mark.asyncio
async def test_tech_module_runs_only_for_detected_technology(mock_server, make_ctx):
    """With a technology present, only its probe set is executed."""
    from zerospecter.core.models import Confidence
    from zerospecter.modules.tech import TECH_PROBES, TechnologyProbeModule
    from zerospecter.recon.tech import TechMatch

    ctx = await make_ctx(mock_server["base"])
    ctx.tech_matches = [
        TechMatch(name="WordPress", category="cms", evidence="body", confidence=Confidence.HIGH),
        TechMatch(name="Unknown Thing", category="other", evidence="x", confidence=Confidence.LOW),
    ]
    outcome = await TechnologyProbeModule().run(ctx)
    assert "tech" not in ctx.skip_reasons
    # Only the WordPress probe set may run; the unknown technology contributes nothing.
    assert all("WordPress" in finding.title for finding in outcome.findings)
    assert any("WordPress" in note for note in outcome.notes)
    assert len(TECH_PROBES["WordPress"]) >= 3


# -------------------------------------------------------------------------
# merged from test_first_run.py - first-run installation
# -------------------------------------------------------------------------

def test_components_are_importable():
    from zerospecter.checks import load_checks
    from zerospecter.modules import MODULES
    from zerospecter.report import GENERATORS

    assert set(MODULES) == {
        "infra", "origin", "files", "dirs", "params", "tech", "vuln", "arsenal",
        "code", "deps",
    }
    assert set(GENERATORS) == {"json", "html", "csv", "sarif"}
    assert len(load_checks()) >= 10


def test_first_run_creates_everything(isolated_home):
    paths = ensure_dirs()
    config = write_default_config()
    assert config == config_path()
    assert config.exists()
    for key in ("home", "reports", "wordlists", "logs"):
        assert paths[key].exists()


def test_data_files_are_bundled():
    from pathlib import Path

    import zerospecter

    data = Path(zerospecter.__file__).resolve().parent / "data"
    assert (data / "sensitive_paths.json").exists()
    assert (data / "fingerprints.json").exists()
    assert (data / "cve_map.json").exists()
    for tier in ("small", "medium", "large"):
        assert (data / "wordlists" / f"{tier}.txt").exists()


def test_scope_defaults_are_safe():
    from zerospecter.core.scope import Scope

    scope = Scope.for_target("https://example.com")
    assert scope.lab_mode is False
    assert scope.include_subdomains is False
    assert scope.check_ip("10.0.0.1").allowed is False


def test_tool_version_comes_from_the_package_version():
    from zerospecter import __version__
    from zerospecter.core.models import TOOL_VERSION

    assert TOOL_VERSION == __version__
