"""injection checks

Merged from test_checks_injection.py, test_checks_secrets.py, test_checks_surface.py, test_template_probes.py, test_vuln_module.py so the suite stays a handful of files; every test is unchanged.
"""

from __future__ import annotations

import pytest
from zerospecter.checks.template_probes import TemplateProbesCheck, load_templates
from zerospecter.core.models import Severity
from zerospecter.checks import CheckContext, build_checks, list_check_metadata, load_checks
from zerospecter.modules.vuln import WebSecurityModule


# -------------------------------------------------------------------------
# merged from test_checks_injection.py - injection checks
# -------------------------------------------------------------------------

# (check name, expected minimum findings on the lab)
INJECTION_CHECKS = [
    ("sql-boolean-blind", 1),
    ("sql-union-candidate", 1),
    ("nosql-injection", 1),
    ("ssrf", 1),
    ("xxe", 1),
    ("path-traversal", 1),
    ("xpath-injection", 1),
    ("ldap-injection", 1),
    ("command-injection", 1),
    ("sql-time-blind", 1),
]


@pytest.mark.parametrize(("check_name", "expected"), INJECTION_CHECKS)
@pytest.mark.asyncio
async def test_injection_check_detects_the_lab(injection_server, make_ctx, run_check, check_name, expected):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check(check_name, ctx)
    assert len(findings) >= expected, f"{check_name} produced no finding on the lab"
    for finding in findings:
        assert finding.check == check_name
        assert finding.evidence
        assert finding.cwe
        assert finding.verification.value in {"confirmed", "indicator", "observed"}


@pytest.mark.parametrize(("check_name", "_expected"), INJECTION_CHECKS)
@pytest.mark.asyncio
async def test_injection_check_is_silent_on_the_benign_server(
    mock_server, make_ctx, run_check, check_name, _expected
):
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check(check_name, ctx)
    assert findings == [], f"{check_name} reported a false positive: {[f.title for f in findings]}"


@pytest.mark.asyncio
async def test_ssrf_evidence_names_the_closed_port(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("ssrf", ctx)
    assert findings
    assert "127.0.0.1:1" in findings[0].evidence or "[::1]:1" in findings[0].evidence
    assert findings[0].verification.value == "confirmed"


@pytest.mark.asyncio
async def test_path_traversal_is_an_indicator_not_a_read(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("path-traversal", ctx)
    assert findings
    # The probe must never request a real sensitive file.
    assert "/etc/passwd" not in findings[0].evidence
    assert findings[0].verification.value == "indicator"


@pytest.mark.asyncio
async def test_time_based_check_respects_the_delay_budget(injection_server, make_ctx, run_check):
    import time

    ctx = await make_ctx(injection_server["base"])
    started = time.monotonic()
    findings = await run_check("sql-time-blind", ctx, blind_delay=1.0)
    elapsed = time.monotonic() - started
    assert findings
    assert elapsed < 12, "time-based probing should stop after the first confirmed parameter"
    assert "Baseline" in findings[0].evidence


@pytest.mark.asyncio
async def test_nosql_requires_an_auth_style_parameter(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("nosql-injection", ctx)
    assert findings
    assert all(f.parameter in {"user", "username", "email", "login", "account", "uid"} for f in findings)


# -------------------------------------------------------------------------
# merged from test_checks_secrets.py - secret checks
# -------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_jwt_and_secrets_are_found(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("secret-in-response", ctx)
    assert findings
    titles = " ".join(finding.title for finding in findings)
    assert "JWT" in titles
    for finding in findings:
        assert finding.check == "secret-in-response"
        assert finding.cwe.startswith("CWE-")
        # evidence must never carry the raw token
        assert "eyJhbGci" not in finding.evidence or "REDACTED" in finding.evidence


@pytest.mark.asyncio
async def test_no_cloud_keys_are_invented(mock_server, make_ctx, run_check):
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check("secret-in-response", ctx)
    titles = " ".join(finding.title for finding in findings)
    for absent in ("AWS access key", "Private key block", "Stripe live key", "Google API key"):
        assert absent not in titles


@pytest.mark.asyncio
async def test_detects_a_key_planted_in_javascript(tmp_path, make_ctx, mock_server):
    """A bundle containing a live-looking key must be reported."""
    from zerospecter.checks.base import CheckContext
    from zerospecter.checks.exposure import SecretInResponseCheck

    ctx = await make_ctx(mock_server["base"])
    body = 'const cfg = { apiKey: "AKIAIOSFODNN7EXAMPLE", host: "db.corp.internal" };'
    check_ctx = CheckContext(
        http=ctx.http,
        base_url=ctx.base_url,
        state=ctx.state,
        crawl=None,
        params=[],
        soft404=ctx.soft404,
        cancel=ctx.cancel,
        baseline_body=body,
    )
    findings = await SecretInResponseCheck(check_ctx).run()
    titles = " ".join(finding.title for finding in findings)
    assert "AWS access key" in titles
    assert "Internal hostname" in titles
    assert all("AKIAIOSFODNN7EXAMPLE" not in finding.evidence for finding in findings)


# -------------------------------------------------------------------------
# merged from test_checks_surface.py - surface checks
# -------------------------------------------------------------------------

PASSIVE_CHECKS = [
    ("web-cache-misconfiguration", 1),
    ("parameter-pollution", 1),
    ("insecure-deserialization", 1),
    ("csrf-protection", 1),
    ("session-configuration", 1),
    ("oauth-configuration", 1),
    ("graphql-security", 1),
    ("api-inventory", 1),
    ("websocket-endpoints", 1),
    ("upload-form", 1),
]


@pytest.mark.parametrize(("check_name", "expected"), PASSIVE_CHECKS)
@pytest.mark.asyncio
async def test_surface_check_detects_the_lab(injection_server, make_ctx, run_check, check_name, expected):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check(check_name, ctx)
    assert len(findings) >= expected, f"{check_name} produced no finding on the lab"
    for finding in findings:
        assert finding.check == check_name
        assert finding.cwe


@pytest.mark.parametrize(("check_name", "_expected"), PASSIVE_CHECKS)
@pytest.mark.asyncio
async def test_surface_check_is_silent_on_the_benign_server(
    mock_server, make_ctx, run_check, check_name, _expected
):
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check(check_name, ctx)
    if check_name == "web-cache-misconfiguration":
        # The benign server sets a cookie without no-store, which is a real observation.
        assert all(f.verification.value == "indicator" for f in findings)
        return
    if check_name == "upload-form":
        assert findings == []
        return
    if check_name == "session-configuration":
        # mock_server sets sessionid without Max-Age: a true positive.
        assert findings and all(f.verification.value == "indicator" for f in findings)
        return
    assert findings == [], f"{check_name} reported a false positive: {[f.title for f in findings]}"


@pytest.mark.asyncio
async def test_deserialization_identifies_the_java_stream(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("insecure-deserialization", ctx)
    assert findings
    assert any("rO0AB" in finding.evidence for finding in findings)
    assert findings[0].severity.value == "high"


@pytest.mark.asyncio
async def test_oauth_flags_the_open_redirect_uri(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("oauth-configuration", ctx)
    titles = [finding.title for finding in findings]
    assert any("redirect_uri" in title for title in titles)
    assert any("implicit" in title for title in titles)


@pytest.mark.asyncio
async def test_graphql_reports_introspection_and_suggestions(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("graphql-security", ctx)
    titles = [finding.title for finding in findings]
    assert any("introspection" in title.lower() for title in titles)
    assert any("suggestion" in title.lower() for title in titles)


@pytest.mark.asyncio
async def test_api_inventory_lists_versions(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("api-inventory", ctx)
    assert findings
    assert "api/v1" in findings[0].evidence and "api/v2" in findings[0].evidence


@pytest.mark.asyncio
async def test_active_form_checks_are_disabled_by_default(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    for name in ("stored-reflection", "mass-assignment"):
        findings = await run_check(name, ctx, active_forms=False)
        assert findings == [], f"{name} must not write to the target without --active-forms"
    assert any("requires --active-forms" in note for note in ctx.state.notes)


@pytest.mark.asyncio
async def test_stored_reflection_when_enabled(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("stored-reflection", ctx, active_forms=True)
    assert findings
    assert findings[0].parameter is None
    assert findings[0].verification.value in {"confirmed", "indicator"}


@pytest.mark.asyncio
async def test_mass_assignment_when_enabled(injection_server, make_ctx, run_check):
    ctx = await make_ctx(injection_server["base"])
    findings = await run_check("mass-assignment", ctx, active_forms=True)
    assert findings
    assert "role" in findings[0].evidence
    assert findings[0].verification.value == "indicator"


@pytest.mark.asyncio
async def test_mixed_content_is_skipped_on_plain_http(mock_server, make_ctx, run_check):
    ctx = await make_ctx(mock_server["base"])
    assert await run_check("mixed-content", ctx) == []


# -------------------------------------------------------------------------
# merged from test_template_probes.py - template probe catalogue
# -------------------------------------------------------------------------

def test_catalogue_is_large_and_complete():
    templates = load_templates()
    assert len(templates) >= 1000, "the shipped catalogue must hold at least 1000 probes"
    ids = [template.id for template in templates]
    assert len(ids) == len(set(ids))
    products = {template.product for template in templates}
    assert len(products) >= 100
    for template in templates:
        assert template.product
        assert template.path is not None
        assert template.cwe.startswith("CWE-")
        assert isinstance(template.severity, Severity)


def test_catalogue_covers_the_expected_families():
    products = {template.product for template in load_templates()}
    for expected in (
        "WordPress", "Joomla", "Drupal", "Jenkins", "Grafana", "Kibana",
        "Spring Boot Actuator", "Elasticsearch", "phpMyAdmin", "GitLab",
        "Docker Registry", "Kubernetes API", "Tomcat", "Laravel",
    ):
        assert expected in products, f"missing product family: {expected}"


def test_severity_distribution_is_sane():
    templates = load_templates()
    critical = [t for t in templates if t.severity is Severity.CRITICAL]
    assert critical, "some probes must be critical (exposed secrets, databases)"
    assert all("CWE-" in t.cwe for t in critical)


@pytest.mark.parametrize(
    ("base", "path", "expected"),
    [
        ("https://x.test/", "admin/", "https://x.test/admin/"),
        ("https://x.test/app/", "/admin/", "https://x.test/app/admin/"),
        ("https://x.test/", ":8080/dashboard/", "http://x.test:8080/dashboard/"),
        ("https://x.test/", ":8443/", "https://x.test:8443/"),
        ("http://127.0.0.1:8899/", ":5000/v2/", "http://127.0.0.1:5000/v2/"),
    ],
)
def test_url_building(base, path, expected):
    assert TemplateProbesCheck.build_url(base, path) == expected


@pytest.mark.asyncio
async def test_engine_finds_known_paths(mock_server, make_ctx, run_check):
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check("template-probes", ctx)
    assert findings, "the engine must find the exposed files on the mock server"
    titles = " ".join(finding.title for finding in findings)
    # .env, .git/config and swagger.json belong to the dedicated file catalogue
    assert "/admin/" in titles
    assert "/login" in titles
    assert "/graphql" in titles
    for finding in findings:
        assert finding.check == "template-probes"
        assert finding.cwe
        assert finding.status_code == 200
        assert finding.evidence


@pytest.mark.asyncio
async def test_file_catalogue_is_not_reprobed(mock_server, make_ctx, run_check):
    """Paths owned by the dedicated file module are not duplicated here."""
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check("template-probes", ctx)
    assert not any(".env" in finding.title for finding in findings)
    assert not any(".git/config" in finding.title for finding in findings)


@pytest.mark.asyncio
async def test_signature_prevents_false_positives(mock_server, make_ctx, run_check):
    """A 200 without the product signature must not be reported."""
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check("template-probes", ctx)
    # mock_server answers /api/v1/ with JSON; no catalogue entry may claim it.
    assert not any("/api/v1/" in finding.endpoint for finding in findings)


@pytest.mark.asyncio
async def test_catch_all_host_produces_nothing(catch_all_server, make_ctx, run_check):
    ctx = await make_ctx(catch_all_server["base"])
    findings = await run_check("template-probes", ctx)
    assert findings == [], "soft-404 detection must suppress a catch-all host"


@pytest.mark.asyncio
async def test_engine_reports_the_matching_signature(mock_server, make_ctx, run_check):
    ctx = await make_ctx(mock_server["base"])
    findings = await run_check("template-probes", ctx)
    admin = next(f for f in findings if "/admin/" in f.title)
    assert "signature matched" in admin.evidence
    assert admin.cwe.startswith("CWE-")
    assert admin.verification.value == "confirmed"


# -------------------------------------------------------------------------
# merged from test_vuln_module.py - web security module
# -------------------------------------------------------------------------

CHECKS = [
    "security-headers",
    "cors-policy",
    "reflected-input",
    "open-redirect",
    "http-methods",
    "information-disclosure",
]


@pytest.mark.asyncio
async def test_vuln_module_runs_checks_and_reports(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=CHECKS)
    outcome = await WebSecurityModule().run(ctx)
    found = {finding.check for finding in outcome.findings}
    assert "security-headers" in found
    assert "cors-policy" in found
    assert "reflected-input" in found
    assert "open-redirect" in found


@pytest.mark.asyncio
async def test_findings_carry_full_metadata(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["security-headers"])
    outcome = await WebSecurityModule().run(ctx)
    assert outcome.findings
    for finding in outcome.findings:
        assert finding.id
        assert finding.title
        assert finding.severity
        assert finding.confidence
        assert finding.endpoint
        assert finding.remediation
        assert finding.references
        assert finding.module == "vuln"


@pytest.mark.asyncio
async def test_missing_csp_is_detected(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["security-headers"])
    outcome = await WebSecurityModule().run(ctx)
    titles = [finding.title for finding in outcome.findings]
    assert any("Content-Security-Policy" in title for title in titles)
    assert any("clickjacking" in title.lower() for title in titles)


@pytest.mark.asyncio
async def test_cors_reflection_is_high_severity(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["cors-policy"])
    outcome = await WebSecurityModule().run(ctx)
    assert outcome.findings
    assert outcome.findings[0].severity.value == "high"
    assert "credential" in outcome.findings[0].title.lower()


@pytest.mark.asyncio
async def test_reflection_finding_names_the_parameter(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["reflected-input"])
    outcome = await WebSecurityModule().run(ctx)
    assert outcome.findings
    assert all(finding.parameter == "q" for finding in outcome.findings)


@pytest.mark.asyncio
async def test_open_redirect_finding(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["open-redirect"])
    outcome = await WebSecurityModule().run(ctx)
    assert outcome.findings
    assert outcome.findings[0].parameter == "url"


@pytest.mark.asyncio
async def test_cookie_check_flags_missing_attributes(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], checks=["cookie-attributes"])
    outcome = await WebSecurityModule().run(ctx)
    assert outcome.findings
    assert all("sessionid" in finding.title for finding in outcome.findings)


@pytest.mark.asyncio
async def test_check_registry_metadata_is_consistent():
    registry = load_checks()
    assert len(registry) >= 10
    metadata = list_check_metadata()
    assert len(metadata) == len(registry)
    for meta in metadata:
        assert meta.name and meta.title and meta.remediation
        assert meta.severity.value in {"critical", "high", "medium", "low", "info"}


def test_build_checks_subset():
    ctx = CheckContext(http=None, base_url="http://127.0.0.1/")
    checks = build_checks(ctx, names=["security-headers", "cors-policy"])
    assert [check.meta.name for check in checks] == ["cors-policy", "security-headers"]


def test_build_checks_unknown_name_raises():
    ctx = CheckContext(http=None, base_url="http://127.0.0.1/")
    with pytest.raises(KeyError):
        build_checks(ctx, names=["does-not-exist"])
