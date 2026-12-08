"""directory discovery

Merged from test_dirs_module.py, test_params_module.py, test_files_module.py, test_infra_module.py, test_origin.py, test_sast.py, test_deps.py so the suite stays a handful of files; every test is unchanged.
"""

from __future__ import annotations

import pytest
from zerospecter.modules.discovery import DirectoryDiscoveryModule
from aiohttp import web
from zerospecter.modules.params import MAX_REQUESTS, ParameterDiscoveryModule, load_param_names
from zerospecter.core.models import Severity
from zerospecter.modules.discovery import SensitiveEntry, SensitiveFileModule
from zerospecter.modules.base import ModuleOutcome
from zerospecter.modules.infra import CDN_PROXIED_PORTS, InfraReconModule
from zerospecter.recon.dns import DnsEnumerator, DnsUnavailable, discover_nameservers
from zerospecter.recon.dns import PortResult, probe_port, resolve_ports, scan_ports
from zerospecter.recon.tech import TechFingerprinter, version_less_than
from zerospecter.modules.origin import OriginDiscoveryModule, classify_address, load_cdn_ranges, load_subdomain_names
import textwrap
from zerospecter.analysis.analysis import RULES, scan_tree
import json
from zerospecter.analysis.analysis import _satisfies, collect_dependencies, load_advisories, match_advisories, parse_package_json, parse_requirements


# -------------------------------------------------------------------------
# merged from test_dirs_module.py - directory discovery
# -------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discovers_listing_and_filters_missing(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    module = DirectoryDiscoveryModule(words=["admin", "admin/", "missing-path"])
    outcome = await module.run(ctx)

    labels = [observation.label for observation in outcome.observations]
    assert "/admin/" in labels
    assert not any("missing-path" in label for label in labels)
    assert any(finding.check == "directory-listing" for finding in outcome.findings)


@pytest.mark.asyncio
async def test_redirect_to_directory_is_recorded(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    outcome = await DirectoryDiscoveryModule(words=["admin"]).run(ctx)
    redirects = [o for o in outcome.observations if o.status == "redirect"]
    assert redirects
    assert redirects[0].label == "/admin/"


@pytest.mark.asyncio
async def test_soft_404_host_produces_no_observations(catch_all_server, make_ctx):
    ctx = await make_ctx(catch_all_server["base"])
    outcome = await DirectoryDiscoveryModule(words=["anything", "whatever", "nothing"]).run(ctx)
    assert outcome.observations == []
    assert outcome.findings == []


@pytest.mark.asyncio
async def test_bundled_wordlists_are_available():
    small = DirectoryDiscoveryModule.load_words("small")
    medium = DirectoryDiscoveryModule.load_words("medium")
    large = DirectoryDiscoveryModule.load_words("large")
    assert len(small) >= 50
    assert len(medium) > len(small)
    assert len(large) > len(medium)
    assert "admin" in small


@pytest.mark.asyncio
async def test_missing_external_wordlist_raises():
    with pytest.raises(FileNotFoundError):
        DirectoryDiscoveryModule.load_words("small", external="/nonexistent/words.txt")


@pytest.mark.asyncio
async def test_extensions_are_probed(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], extensions=["json"])
    outcome = await DirectoryDiscoveryModule(words=["swagger"]).run(ctx)
    labels = [observation.label for observation in outcome.observations]
    assert "/swagger.json" in labels


# -------------------------------------------------------------------------
# merged from test_params_module.py - parameter discovery
# -------------------------------------------------------------------------

def test_wordlist_is_bundled():
    names = load_param_names()
    assert len(names) >= 100
    assert {"debug", "url", "file", "redirect", "callback"} <= set(names)
    assert len(names) <= MAX_REQUESTS


@pytest.fixture
async def param_server():
    async def index(request: web.Request) -> web.Response:
        body = "<html><body>home</body></html>"
        if "debug" in request.query or "format" in request.query:
            body = "<html><body>home with diagnostics enabled and a much longer debug banner</body></html>"
        return web.Response(text=body, content_type="text/html")

    app = web.Application()
    app.router.add_get("/", index)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}/"
    await runner.cleanup()


@pytest.mark.asyncio
async def test_hidden_parameters_are_discovered(param_server, make_ctx):
    ctx = await make_ctx(param_server)
    outcome = await ParameterDiscoveryModule().run(ctx)

    discovered = {observation.label for observation in outcome.observations}
    assert {"debug", "format"} <= discovered
    assert any(finding.check == "hidden-parameter" for finding in outcome.findings)
    # the discovered names are handed to the web module
    assert {"debug", "format"} <= {param.name for param in ctx.params}


@pytest.mark.asyncio
async def test_nothing_is_invented_on_a_static_page(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    outcome = await ParameterDiscoveryModule().run(ctx)
    assert outcome.findings == []
    assert any("found no additional accepted parameter" in note for note in ctx.notes)


@pytest.mark.asyncio
async def test_known_parameters_are_not_retested(param_server, make_ctx):
    from zerospecter.recon.crawl import Parameter

    ctx = await make_ctx(param_server)
    ctx.params = [Parameter(name="debug", value="", source="query", url=ctx.base_url)]
    outcome = await ParameterDiscoveryModule().run(ctx)
    labels = {observation.label for observation in outcome.observations}
    assert "debug" not in labels
    assert "format" in labels


# -------------------------------------------------------------------------
# merged from test_files_module.py - sensitive file discovery
# -------------------------------------------------------------------------

ENTRIES = [
    SensitiveEntry(
        path=".env",
        group="secrets",
        severity=Severity.CRITICAL,
        signatures=["(?m)^[A-Z][A-Z0-9_]{2,}\\s*="],
        description="Environment file with credentials.",
        remediation="Remove it from the web root.",
    ),
    SensitiveEntry(
        path=".git/config",
        group="vcs",
        severity=Severity.HIGH,
        signatures=["\\[core\\]"],
    ),
    SensitiveEntry(path="protected", group="config", severity=Severity.MEDIUM),
    SensitiveEntry(path="missing.txt", group="config", severity=Severity.LOW),
]


@pytest.mark.asyncio
async def test_detects_exposed_env_and_git(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    outcome = await SensitiveFileModule(entries=ENTRIES).run(ctx)

    titles = [finding.title for finding in outcome.findings]
    assert any(".env" in title for title in titles)
    assert any(".git/config" in title for title in titles)
    assert not any("missing.txt" in title for title in titles)


@pytest.mark.asyncio
async def test_evidence_is_redacted(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    outcome = await SensitiveFileModule(entries=ENTRIES).run(ctx)
    env = next(f for f in outcome.findings if ".env" in f.title)
    assert env.severity is Severity.CRITICAL
    assert "hunter2secret" not in env.evidence
    assert "REDACTED" in env.evidence
    assert "signature" in env.evidence


@pytest.mark.asyncio
async def test_protected_resource_is_an_observation_not_a_finding(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"])
    outcome = await SensitiveFileModule(entries=ENTRIES).run(ctx)
    protected = [o for o in outcome.observations if o.label == "/protected"]
    assert protected and protected[0].status == "protected"
    assert not any("protected" in f.title for f in outcome.findings)


@pytest.mark.asyncio
async def test_soft_404_pages_are_not_reported(catch_all_server, make_ctx):
    ctx = await make_ctx(catch_all_server["base"])
    entries = [SensitiveEntry(path=".env", group="secrets", severity=Severity.HIGH)]
    outcome = await SensitiveFileModule(entries=entries).run(ctx)
    assert outcome.findings == []


@pytest.mark.asyncio
async def test_bundled_catalogue_loads():
    entries = SensitiveFileModule.load_entries()
    assert len(entries) >= 50
    paths = {entry.path for entry in entries}
    assert {".env", ".git/config", ".aws/credentials"} <= paths
    assert all(entry.severity for entry in entries)


# -------------------------------------------------------------------------
# merged from test_infra_module.py - infrastructure recon
# -------------------------------------------------------------------------

class _FakeRdata:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _FakeAnswer(list):
    pass


class FakeResolver:
    def __init__(self, mapping):
        self.mapping = mapping

    async def resolve(self, name, rdtype):
        value = self.mapping.get(rdtype)
        if value is None:
            raise RuntimeError("NXDOMAIN")
        return _FakeAnswer(value)


@pytest.mark.asyncio
async def test_open_port_is_detected(mock_server):
    result = await probe_port("127.0.0.1", mock_server["port"], timeout=2.0)
    assert isinstance(result, PortResult)
    assert result.state == "open"
    assert result.latency_ms >= 0


@pytest.mark.asyncio
async def test_closed_port_is_reported_closed(mock_server):
    ports = resolve_ports("1")
    results = await scan_ports("127.0.0.1", ports, concurrency=1, timeout=0.6)
    assert results[0].state in ("closed", "filtered", "error")


def test_port_spec_parsing():
    assert resolve_ports("22,80,443") == [22, 80, 443]
    assert resolve_ports("80-82") == [80, 81, 82]
    assert 443 in resolve_ports("web")
    assert len(resolve_ports("top20")) == 20
    assert resolve_ports("") == sorted(set(resolve_ports("top100")))


def test_technology_fingerprint_from_headers():
    fingerprinter = TechFingerprinter.from_data()
    matches = fingerprinter.analyse(
        {"server": "nginx/1.18.0", "content-type": "text/html"},
        "<html><body>hello</body></html>",
    )
    names = {match.name for match in matches}
    assert "nginx" in names
    nginx = next(match for match in matches if match.name == "nginx")
    assert nginx.version == "1.18.0"
    assert "server" in nginx.evidence


def test_technology_fingerprint_from_cookies_and_body():
    fingerprinter = TechFingerprinter.from_data()
    matches = fingerprinter.analyse(
        {},
        "<script src='/wp-content/themes/x.js'></script>",
        cookies={"wordpress_logged_in": "1"},
    )
    assert "WordPress" in {match.name for match in matches}


def test_cdn_detection():
    fingerprinter = TechFingerprinter.from_data()
    vendors = fingerprinter.detect_cdn_waf({"cf-ray": "abc123", "server": "cloudflare"})
    assert any("Cloudflare" in vendor for vendor in vendors)


def test_cve_correlation_is_version_gated():
    fingerprinter = TechFingerprinter.from_data()
    matches = fingerprinter.analyse({"server": "nginx/1.18.0"}, "")
    hints = fingerprinter.correlate_cves(matches)
    assert any(hint.cve_id == "CVE-2021-23017" for hint in hints)

    patched = fingerprinter.analyse({"server": "nginx/1.25.3"}, "")
    assert fingerprinter.correlate_cves(patched) == []


def test_version_comparison():
    assert version_less_than("1.18.0", "1.21.0")
    assert not version_less_than("1.21.0", "1.21.0")
    assert not version_less_than("", "1.0")


@pytest.mark.asyncio
async def test_dns_enumeration_with_fake_resolver():
    resolver = FakeResolver(
        {
            "A": [_FakeRdata(address="93.184.216.34")],
            "MX": [_FakeRdata(preference=10, exchange="mail.example.test")],
            "TXT": [_FakeRdata(strings=[b"v=spf1 +all"])],
            "NS": [_FakeRdata(target="ns1.example.test.")],
        }
    )
    result = await DnsEnumerator(resolver=resolver).enumerate("example.test")
    assert result.records["A"] == ["93.184.216.34"]
    assert result.records["MX"] == ["10 mail.example.test"]
    assert result.records["TXT"] == ["v=spf1 +all"]
    assert result.records["NS"] == ["ns1.example.test"]
    assert "CNAME" in result.errors
    assert result.has_records is True


@pytest.mark.asyncio
async def test_infra_module_reports_open_port_and_technology(mock_server, make_ctx):
    ctx = await make_ctx(mock_server["base"], ports=str(mock_server["port"]))
    outcome = await InfraReconModule().run(ctx)

    ports = [o for o in outcome.observations if o.kind == "port" and o.status == "open"]
    assert ports and ports[0].label == str(mock_server["port"])

    tech = [o for o in outcome.observations if o.kind == "technology"]
    assert any("PHP" in o.label for o in tech)
    assert any("DNS" in note or "IP address" in note for note in outcome.notes)


@pytest.mark.asyncio
async def test_cdn_edge_ports_are_observations_not_findings(mock_server, make_ctx, monkeypatch):
    """A CDN edge accepting 8080 says nothing about the origin server."""
    ctx = await make_ctx(mock_server["base"], ports="8080")
    module = InfraReconModule()
    module._cdn_vendors = ["Cloudflare (header cf-ray)"]

    async def fake_scan(host, ports, **kwargs):  # noqa: ANN001, ANN003
        return [PortResult(port=8080, state="open", service="http", latency_ms=1.0)]

    monkeypatch.setattr("zerospecter.modules.infra.scan_ports", fake_scan)
    outcome = ModuleOutcome()
    await module._stage_ports(ctx, outcome)

    assert outcome.findings == []
    assert outcome.observations
    assert "CDN edge" in outcome.observations[0].detail
    assert any("belongs to Cloudflare" in note for note in outcome.notes)


@pytest.mark.asyncio
async def test_same_port_without_cdn_is_a_finding(mock_server, make_ctx, monkeypatch):
    ctx = await make_ctx(mock_server["base"], ports="8080")
    module = InfraReconModule()
    module._cdn_vendors = []

    async def fake_scan(host, ports, **kwargs):  # noqa: ANN001, ANN003
        return [PortResult(port=8080, state="open", service="http", latency_ms=1.0)]

    monkeypatch.setattr("zerospecter.modules.infra.scan_ports", fake_scan)
    outcome = ModuleOutcome()
    await module._stage_ports(ctx, outcome)

    assert [finding.check for finding in outcome.findings] == ["exposed-service"]


def test_cdn_proxied_port_set():
    assert {80, 443, 8080, 8443} <= CDN_PROXIED_PORTS
    assert 22 not in CDN_PROXIED_PORTS


@pytest.mark.asyncio
async def test_dns_falls_back_to_system_resolver(monkeypatch):
    def unavailable(self):  # noqa: ANN001
        raise DnsUnavailable("no resolv.conf on this host")

    async def fake_addresses(domain):  # noqa: ANN001
        return ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    monkeypatch.setattr(DnsEnumerator, "_build_resolver", unavailable)
    monkeypatch.setattr(DnsEnumerator, "_system_addresses", staticmethod(fake_addresses))

    result = await DnsEnumerator().enumerate("example.com")
    assert result.records["A"] == ["93.184.216.34"]
    assert result.records["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert any("system resolver" in note for note in result.notes)


@pytest.mark.asyncio
async def test_unreachable_resolver_does_not_stall(monkeypatch):
    class TimeoutResolver:
        async def resolve(self, name, rdtype):
            raise RuntimeError("The DNS operation timed out after 2.0 seconds")

    calls = {"n": 0}

    async def fake_addresses(domain):  # noqa: ANN001
        calls["n"] += 1
        return ["1.2.3.4"]

    monkeypatch.setattr(DnsEnumerator, "_system_addresses", staticmethod(fake_addresses))
    result = await DnsEnumerator(resolver=TimeoutResolver()).enumerate("example.com")

    assert result.records["A"] == ["1.2.3.4"]
    assert calls["n"] == 1  # bailed out after the first transport failure
    assert any("unreachable" in note for note in result.notes)


def test_nameserver_discovery_honours_the_environment(monkeypatch):
    monkeypatch.setenv("ZEROSPECTER_DNS", "9.9.9.9,not-an-ip")
    servers = discover_nameservers()
    assert servers[0] == "9.9.9.9"
    assert "not-an-ip" not in servers


# -------------------------------------------------------------------------
# merged from test_origin.py - origin discovery
# -------------------------------------------------------------------------

class _Rdata:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _Answer(list):
    pass


class OriginFakeResolver:
    def __init__(self, mapping):
        self.mapping = mapping

    async def resolve(self, name, rdtype):
        value = self.mapping.get(rdtype)
        if value is None:
            raise RuntimeError("NXDOMAIN")
        return _Answer(value)


def test_subdomain_wordlist_is_bundled():
    names = load_subdomain_names()
    assert len(names) >= 150
    for expected in ("www", "mail", "dev", "staging", "api", "admin", "vpn", "jenkins"):
        assert expected in names


def test_published_cdn_ranges_are_loaded():
    ranges = load_cdn_ranges()
    assert len(ranges) >= 40
    providers = {provider for provider, _ in ranges}
    assert {"Cloudflare", "Fastly", "Amazon CloudFront", "Akamai"} <= providers


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("104.26.6.58", "Cloudflare"),      # the address from the real report
        ("104.16.1.1", "Cloudflare"),
        ("172.67.69.91", "Cloudflare"),
        ("151.101.1.1", "Fastly"),
        ("13.32.5.5", "Amazon CloudFront"),
        ("8.8.8.8", ""),
        ("203.0.113.10", ""),
    ],
)
def test_address_classification(address, expected):
    assert classify_address(address, load_cdn_ranges()) == expected


@pytest.mark.asyncio
async def test_candidate_hosts_come_from_dns_and_prefixes():
    from zerospecter.recon.dns import DnsResult

    module = OriginDiscoveryModule()
    dns = DnsResult(
        domain="example.test",
        records={
            "MX": ["10 mail.example.test"],
            "CNAME": ["shop.example.test"],
            "TXT": ["v=spf1 include:spf.example.test -all"],
        },
    )
    candidates = module._candidate_hosts("example.test", dns, ["*.www.example.test", "example.test"])
    assert candidates["mail.example.test"] == "MX record"
    assert candidates["shop.example.test"] == "CNAME record"
    assert candidates["spf.example.test"] == "SPF record"
    assert candidates["www.example.test"] == "certificate SAN"
    # the 200-name wordlist from the operator command list drives the prefixes
    assert "direct.example.test" in candidates
    assert "origin.example.test" in candidates
    assert len(candidates) > 150


@pytest.mark.asyncio
async def test_origin_behind_cdn_is_reported(make_ctx, monkeypatch):
    ctx = await make_ctx("http://example.test")
    resolver = OriginFakeResolver(
        {
            "A": [_Rdata(address="104.26.6.58")],
            "MX": [_Rdata(preference=10, exchange="mail.example.test")],
        }
    )

    async def fake_resolve(name, port=443):
        return ["93.184.216.34"] if name == "mail.example.test" else []

    monkeypatch.setattr(ctx.scope, "resolve", fake_resolve)
    outcome = await OriginDiscoveryModule(resolver=resolver).run(ctx)

    assert any(entry.label == "104.26.6.58" and entry.status == "edge" for entry in outcome.observations)
    titles = [finding.title for finding in outcome.findings]
    assert any("mail.example.test" in title for title in titles)
    candidate = next(f for f in outcome.findings if "mail.example.test" in f.title)
    assert candidate.check == "origin-ip"
    assert candidate.cwe == "CWE-668"
    assert "93.184.216.34" in candidate.endpoint
    # --osint was not enabled, so no fingerprint claim is made.
    assert "fingerprint" not in candidate.title.lower()
    assert any("--osint" in note for note in outcome.notes)


@pytest.mark.asyncio
async def test_direct_host_is_not_treated_as_cdn(make_ctx, monkeypatch):
    ctx = await make_ctx("http://direct.test")
    resolver = OriginFakeResolver({"A": [_Rdata(address="203.0.113.10")]})

    async def fake_resolve(name, port=443):
        return []

    monkeypatch.setattr(ctx.scope, "resolve", fake_resolve)
    outcome = await OriginDiscoveryModule(resolver=resolver).run(ctx)
    assert outcome.findings == []
    assert any("not a known CDN range" in note for note in outcome.notes)


@pytest.mark.asyncio
async def test_ip_target_is_skipped(make_ctx):
    ctx = await make_ctx("http://127.0.0.1:9")
    outcome = await OriginDiscoveryModule().run(ctx)
    assert outcome.findings == []
    assert "origin" in ctx.skip_reasons
    assert "IP address" in ctx.skip_reasons["origin"]


# -------------------------------------------------------------------------
# merged from test_sast.py - static analysis
# -------------------------------------------------------------------------

VULNERABLE = {
    "app.py": textwrap.dedent(
        """
        import os, subprocess, pickle, hashlib

        API_KEY = "sk-live-abcdefghijklmnop123456"
        DEBUG = True

        def run(user_input):
            os.system("ping " + user_input)
            subprocess.run("ls " + user_input, shell=True)
            eval(user_input)
            pickle.loads(user_input.encode())
            return hashlib.md5(user_input.encode()).hexdigest()
        """
    ),
    "client.js": textwrap.dedent(
        """
        const token = "eyJhbGciOiJub25lIn0";
        function render(data) { document.getElementById('x').innerHTML = data; }
        eval(location.hash);
        """
    ),
    "index.php": textwrap.dedent(
        """
        <?php
        include($_GET['page']);
        system($_GET['cmd']);
        $password = "hunter2secret";
        """
    ),
    "Api.java": textwrap.dedent(
        """
        public class Api {
            void run(String input) throws Exception {
                Runtime.getRuntime().exec("sh -c " + input);
                new ObjectInputStream(stream);
            }
        }
        """
    ),
    "config.yml": textwrap.dedent(
        """
        database:
          password: "supersecretvalue"
        debug: true
        """
    ),
}

CLEAN = {
    "good.py": textwrap.dedent(
        """
        import subprocess, secrets

        def ping(host: str) -> str:
            result = subprocess.run(["ping", "-c", "1", host], capture_output=True, shell=False)
            return secrets.token_urlsafe(32) + result.stdout.decode()
        """
    ),
    "good.js": "const el = document.getElementById('x'); el.textContent = value;\n",
}


@pytest.fixture
def vulnerable_tree(tmp_path):
    for name, content in VULNERABLE.items():
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text("eval(location.hash);", encoding="utf-8")
    return tmp_path


def test_rules_have_unique_ids_and_cwe():
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert rule.cwe.startswith("CWE-")
        assert rule.severity in {"critical", "high", "medium", "low"}
        assert rule.languages


def test_vulnerable_tree_is_flagged(vulnerable_tree):
    summary = scan_tree(vulnerable_tree)
    found = {match.rule.id for match in summary.matches}
    expected = {
        "PY-OS-SYSTEM",
        "PY-SHELL-TRUE",
        "PY-EVAL",
        "PY-PICKLE",
        "PY-HARDCODED-SECRET",
        "PY-DEBUG-ON",
        "PY-WEAK-HASH",
        "JS-INNERHTML",
        "JS-HARDCODED-SECRET",
        "PHP-INCLUDE-INPUT",
        "PHP-SHELL",
        "PHP-HARDCODED-SECRET",
        "JAVA-RUNTIME-EXEC",
        "JAVA-DESERIALIZE",
        "CFG-DEBUG-FLAG",
    }
    assert expected <= found, f"missing: {expected - found}"
    assert summary.files_scanned >= 5


def test_line_numbers_point_at_the_code(vulnerable_tree):
    summary = scan_tree(vulnerable_tree)
    os_system = next(match for match in summary.matches if match.rule.id == "PY-OS-SYSTEM")
    lines = (vulnerable_tree / os_system.path).read_text(encoding="utf-8").splitlines()
    assert "os.system" in lines[os_system.line - 1]


def test_vendor_directories_are_skipped(vulnerable_tree):
    summary = scan_tree(vulnerable_tree)
    assert all("node_modules" not in match.path for match in summary.matches)


def test_clean_code_produces_no_findings(tmp_path):
    for name, content in CLEAN.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    summary = scan_tree(tmp_path)
    assert summary.matches == []
    assert summary.files_scanned == 2


def test_missing_path_is_reported(tmp_path):
    summary = scan_tree(tmp_path / "does-not-exist")
    assert summary.errors
    assert summary.matches == []


@pytest.mark.asyncio
async def test_module_reports_file_and_line(tmp_path, make_ctx, mock_server):
    (tmp_path / "leak.py").write_text('api_key = "sk-live-abcdefghijklmnop"\n', encoding="utf-8")
    from zerospecter.modules.source import SourceCodeModule

    ctx = await make_ctx(mock_server["base"], source_path=str(tmp_path))
    outcome = await SourceCodeModule().run(ctx)
    assert outcome.findings
    finding = outcome.findings[0]
    assert finding.endpoint == "leak.py:1"
    assert finding.method == "STATIC"
    assert finding.scan_type == "source"
    assert finding.cwe == "CWE-798"
    assert "sk-live-abcdefghijklmnop" not in finding.evidence


@pytest.mark.asyncio
async def test_module_skips_without_source(make_ctx, mock_server):
    from zerospecter.modules.source import SourceCodeModule

    ctx = await make_ctx(mock_server["base"])
    outcome = await SourceCodeModule().run(ctx)
    assert outcome.findings == []
    assert "code" in ctx.skip_reasons


# -------------------------------------------------------------------------
# merged from test_deps.py - dependency analysis
# -------------------------------------------------------------------------

def test_requirements_parsing(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        textwrap.dedent(
            """
            # comment
            Django==4.0.0
            requests>=2.20
            flask
            -r other.txt
            """
        ),
        encoding="utf-8",
    )
    dependencies = parse_requirements(path)
    names = {dependency.name.lower(): dependency for dependency in dependencies}
    assert names["django"].version == "4.0.0"
    assert names["requests"].version == "2.20"
    assert names["flask"].version == ""
    assert "other.txt" not in names


def test_package_json_parsing(tmp_path):
    path = tmp_path / "package.json"
    path.write_text(
        json.dumps({"dependencies": {"express": "^4.17.1", "lodash": "4.17.20"}}), encoding="utf-8"
    )
    dependencies = {dependency.name: dependency for dependency in parse_package_json(path)}
    assert dependencies["express"].version == "4.17.1"
    assert dependencies["lodash"].version == "4.17.20"


@pytest.mark.parametrize(
    ("version", "expression", "expected"),
    [
        ("4.0.0", "<4.2.11", True),
        ("4.2.11", "<4.2.11", False),
        ("4.2.12", "<4.2.11", False),
        ("2.9", "<2.10.0", True),
        ("1.0", "<=1.0", True),
        ("", "<1.0", False),
        ("1.0", "garbage", False),
    ],
)
def test_version_matching(version, expression, expected):
    assert _satisfies(version, expression) is expected


def test_advisory_database_is_valid():
    advisories = load_advisories()
    assert len(advisories) >= 30
    for package, entries in advisories.items():
        assert entries, f"{package} has no entries"
        for advisory in entries:
            assert advisory.id.startswith("CVE-")
            assert advisory.affected.startswith(("<", "<=", "=="))
            assert advisory.severity in {"critical", "high", "medium", "low"}


def test_collect_and_match(tmp_path):
    (tmp_path / "requirements.txt").write_text("Django==4.0.0\nPyYAML==5.3\n", encoding="utf-8")
    dependencies, manifests, notes = collect_dependencies(tmp_path)
    assert manifests == ["requirements.txt"]
    assert len(dependencies) == 2

    matches = match_advisories(dependencies)
    ids = {advisory.id for _, advisory in matches}
    assert "CVE-2024-27351" in ids  # django < 4.2.11
    assert "CVE-2020-14343" in ids  # pyyaml < 5.4


def test_patched_version_produces_no_match(tmp_path):
    (tmp_path / "requirements.txt").write_text("Django==5.0.6\n", encoding="utf-8")
    dependencies, _, _ = collect_dependencies(tmp_path)
    assert match_advisories(dependencies) == []


def test_unpinned_dependency_is_noted(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    dependencies, _, notes = collect_dependencies(tmp_path)
    assert dependencies[0].version == ""
    assert match_advisories(dependencies) == []
    assert any("unpinned" in note for note in notes)


def test_no_manifest_is_noted(tmp_path):
    dependencies, manifests, notes = collect_dependencies(tmp_path)
    assert dependencies == []
    assert manifests == []
    assert any("no supported manifest" in note for note in notes)


def test_gemfile_lock_parsing(tmp_path):
    (tmp_path / "Gemfile.lock").write_text(
        textwrap.dedent(
            """
            GEM
              specs:
                actionpack (6.1.0)
                nokogiri (1.13.0)
            """
        ),
        encoding="utf-8",
    )
    dependencies, manifests, _ = collect_dependencies(tmp_path)
    names = {dependency.name for dependency in dependencies}
    assert "actionpack" in names
    assert manifests == ["Gemfile.lock"]
    ids = {advisory.id for _, advisory in match_advisories(dependencies)}
    assert "CVE-2024-26143" in ids


@pytest.mark.asyncio
async def test_module_reports_matches_with_cwe(tmp_path, make_ctx, mock_server):
    (tmp_path / "requirements.txt").write_text("Django==4.0.0\n", encoding="utf-8")
    from zerospecter.modules.source import DependencyModule

    ctx = await make_ctx(mock_server["base"], source_path=str(tmp_path))
    outcome = await DependencyModule().run(ctx)
    assert outcome.findings
    finding = outcome.findings[0]
    assert finding.check == "dependency-vulnerability"
    assert finding.cwe
    assert finding.scan_type == "source"
    assert finding.verification.value == "indicator"
    assert "CVE-" in finding.title
