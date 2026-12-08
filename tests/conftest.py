"""Shared fixtures: local aiohttp mock servers, no internet required."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re

import pytest
import pytest_asyncio
from aiohttp import web

from zerospecter.core.runtime import ScanOptions
from zerospecter.core.runtime import create_context


def _jwt_none_alg() -> str:
    def segment(payload: dict) -> str:
        raw = json.dumps(payload, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{segment({'alg': 'none', 'typ': 'JWT'})}.{segment({'sub': '1', 'role': 'user'})}."


INDEX_HTML = """<!doctype html>
<html><head><title>ZeroSpecter Mock</title>
<script src="/static/app.js"></script></head>
<body>
<h1>Mock application</h1>
<a href="/api/v1/">API</a>
<a href="/login">Login</a>
<a href="/redirect?url=/home">Continue</a>
<!-- TODO: remove staging credentials before release -->
<form action="/search" method="get"><input name="q" type="text"></form>
</body></html>
"""

APP_JS = """
const q = location.hash;
document.getElementById('out').innerHTML = q;
const token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
fetch('/api/v1/users');
"""


async def _index(request: web.Request) -> web.Response:
    response = web.Response(text=INDEX_HTML, content_type="text/html")
    response.headers["X-Powered-By"] = "PHP/7.4.3"
    response.headers["Set-Cookie"] = "sessionid=abc123def456; Path=/"
    origin = request.headers.get("Origin", "")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


async def _api(request: web.Request) -> web.Response:
    return web.json_response({"version": "1", "items": [1, 2, 3]})


async def _app_js(request: web.Request) -> web.Response:
    return web.Response(text=APP_JS, content_type="application/javascript")


async def _env(request: web.Request) -> web.Response:
    body = "DB_HOST=localhost\nDB_PASSWORD=hunter2secret\nSECRET_KEY=abcdef123456\n"
    return web.Response(text=body, content_type="text/plain")


async def _git_config(request: web.Request) -> web.Response:
    return web.Response(
        text="[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
        content_type="text/plain",
    )


async def _backup(request: web.Request) -> web.Response:
    return web.Response(body=b"PK\x03\x04fake-zip-content", content_type="application/zip")


async def _admin(request: web.Request) -> web.Response:
    return web.HTTPPermanentRedirect("/admin/")


async def _admin_dir(request: web.Request) -> web.Response:
    body = "<html><head><title>Index of /admin/</title></head><body><pre><a href='../'>../</a><a href='db.sql'>db.sql</a></pre></body></html>"
    return web.Response(text=body, content_type="text/html")


async def _protected(request: web.Request) -> web.Response:
    return web.Response(status=401, text="authentication required")


async def _redirect(request: web.Request) -> web.Response:
    target = request.query.get("url", "/")
    raise web.HTTPFound(location=target)


async def _cors(request: web.Request) -> web.Response:
    origin = request.headers.get("Origin", "")
    response = web.json_response({"ok": True})
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


async def _reflect(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    return web.Response(text=f"<html><body><div>{value}</div></body></html>", content_type="text/html")


async def _sqlerr(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'" in value:
        body = "You have an error in your SQL syntax; check the manual near ''' at line 1"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(text="<html><body>search</body></html>", content_type="text/html")


async def _ssti(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "{{7*7}}" in value:
        return web.Response(text="<html><body>total: 49</body></html>", content_type="text/html")
    return web.Response(text="<html><body>search page</body></html>", content_type="text/html")


async def _graphql(request: web.Request) -> web.Response:
    body = await request.text()
    if "__schema" in body or "zzzNotAField" in body:
        return web.json_response(
            {"errors": [{"message": "Cannot query field on type 'Query'"}]}
        )
    return web.json_response({"data": {"__typename": "Query"}})


async def _swagger(request: web.Request) -> web.Response:
    return web.json_response({"swagger": "2.0", "paths": {"/api/v1/": {}}})


async def _debug(request: web.Request) -> web.Response:
    body = "<html><body><h1>Debug</h1><pre>Traceback (most recent call last):\n  File 'app.py', line 42\nKeyError: 'user'</pre></body></html>"
    return web.Response(text=body, content_type="text/html")


async def _slow(request: web.Request) -> web.Response:
    await asyncio.sleep(2.0)
    return web.Response(text="late")


async def _flaky(request: web.Request) -> web.Response:
    state = request.app["state"]
    state["flaky"] += 1
    if state["flaky"] <= 2:
        return web.Response(status=500, text="temporary failure")
    return web.Response(text="recovered")


async def _ratelimit(request: web.Request) -> web.Response:
    return web.Response(status=429, text="slow down", headers={"Retry-After": "1"})


async def _big(request: web.Request) -> web.Response:
    return web.Response(text="A" * 500_000, content_type="text/plain")


async def _method(request: web.Request) -> web.Response:
    if request.method == "OPTIONS":
        return web.Response(headers={"Allow": "GET, POST, PUT, TRACE"})
    return web.Response(text="ok")


async def _jwt(request: web.Request) -> web.Response:
    response = web.Response(text="<html><body>token page</body></html>", content_type="text/html")
    response.headers["Set-Cookie"] = f"token={_jwt_none_alg()}; Path=/; HttpOnly"
    return response


async def _login(request: web.Request) -> web.Response:
    response = web.Response(text="<html><body>login</body></html>", content_type="text/html")
    response.headers["Set-Cookie"] = "session=xyz789; Path=/; SameSite=None"
    return response


async def _sitemap(request: web.Request) -> web.Response:
    return web.Response(
        text="<?xml version='1.0'?><urlset><url><loc>/api/v1/</loc></url></urlset>",
        content_type="application/xml",
    )


async def _robots(request: web.Request) -> web.Response:
    return web.Response(text="User-agent: *\nDisallow: /admin/\n", content_type="text/plain")


def build_app() -> web.Application:
    app = web.Application()
    app["state"] = {"flaky": 0}
    app.router.add_get("/", _index)
    app.router.add_get("/api/v1/", _api)
    app.router.add_get("/static/app.js", _app_js)
    app.router.add_get("/.env", _env)
    app.router.add_get("/.git/config", _git_config)
    app.router.add_get("/backup.zip", _backup)
    app.router.add_get("/admin", _admin)
    app.router.add_get("/admin/", _admin_dir)
    app.router.add_get("/protected", _protected)
    app.router.add_get("/redirect", _redirect)
    app.router.add_get("/cors", _cors)
    app.router.add_get("/reflect", _reflect)
    app.router.add_get("/search", _reflect)
    app.router.add_get("/sqlerr", _sqlerr)
    app.router.add_get("/ssti", _ssti)
    app.router.add_route("*", "/graphql", _graphql)
    app.router.add_get("/swagger.json", _swagger)
    app.router.add_get("/debug", _debug)
    app.router.add_get("/slow", _slow)
    app.router.add_get("/flaky", _flaky)
    app.router.add_get("/ratelimit", _ratelimit)
    app.router.add_get("/big", _big)
    app.router.add_route("*", "/method", _method)
    app.router.add_get("/jwt", _jwt)
    app.router.add_get("/login", _login)
    app.router.add_get("/sitemap.xml", _sitemap)
    app.router.add_get("/robots.txt", _robots)
    return app


def build_catch_all_app() -> web.Application:
    """Every unknown path returns 200 with the same body (soft-404 host)."""

    async def index(request: web.Request) -> web.Response:
        return web.Response(text="<html><body><h1>Home</h1></body></html>", content_type="text/html")

    async def catch_all(request: web.Request) -> web.Response:
        body = (
            "<html><head><title>Page not found</title></head><body>"
            "<h1>We could not find that page</h1><p>Try the home page.</p>"
            "</body></html>"
        )
        return web.Response(text=body, content_type="text/html", status=200)

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_route("*", "/{tail:.*}", catch_all)
    return app


async def _serve(app: web.Application) -> tuple[str, web.AppRunner, int]:
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return f"http://127.0.0.1:{port}", runner, port


@pytest_asyncio.fixture
async def mock_server():
    app = build_app()
    base, runner, port = await _serve(app)
    yield {"base": base, "port": port, "app": app}
    await runner.cleanup()


@pytest_asyncio.fixture
async def catch_all_server():
    app = build_catch_all_app()
    base, runner, port = await _serve(app)
    yield {"base": base, "port": port}
    await runner.cleanup()


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own ~/.zerospecter so nothing leaks between runs."""
    home = tmp_path / "zerospecter-home"
    monkeypatch.setenv("ZEROSPECTER_HOME", str(home))
    home.mkdir(parents=True, exist_ok=True)
    yield home


@pytest.fixture
def lab_options():
    def _factory(**overrides) -> ScanOptions:
        defaults = {
            "lab_mode": True,
            "rate": 500.0,
            "threads": 8,
            "timeout": 5.0,
            "retries": 1,
            "depth": 0,
            "ports": "22,80,443",
            "wordlist_tier": "small",
            "max_requests": 5000,
        }
        defaults.update(overrides)
        return ScanOptions(**defaults)

    return _factory


@pytest_asyncio.fixture
async def make_ctx(lab_options):
    """Build a real ScanContext (real client, scope, limiter) for a mock target."""
    created = []

    async def _make(target: str, calibrate: bool = True, **overrides):
        options = lab_options(**overrides)
        ctx = await create_context(target, options)
        if calibrate:
            await ctx.calibrate_soft404()
        created.append(ctx)
        return ctx

    yield _make
    for ctx in created:
        await ctx.http.close()


@pytest_asyncio.fixture
async def run_check():
    """Run one registered check against a context, exactly like the vuln module."""
    from zerospecter.checks import CheckContext, build_checks
    from zerospecter.recon.crawl import Crawler
    from zerospecter.recon.crawl import dedupe_parameters, extract_query_params

    async def _run(check_name: str, ctx, active_forms: bool = False, blind_delay: float = 1.0):
        crawl = ctx.crawl_result
        if crawl is None:
            crawl = await Crawler(
                ctx.http, ctx.base_url, max_pages=3, max_scripts=3, cancel=ctx.cancel
            ).crawl()
            ctx.crawl_result = crawl
        params = list(extract_query_params(ctx.base_url))
        for link in crawl.links[:40]:
            params.extend(extract_query_params(link))
        baseline = await ctx.http.get(ctx.base_url)
        ctx.baseline_body = baseline.body or ""
        check_ctx = CheckContext(
            http=ctx.http,
            base_url=ctx.base_url,
            state=ctx.state,
            crawl=crawl,
            params=dedupe_parameters(params),
            tech=ctx.tech_matches,
            tls=ctx.tls_info,
            soft404=ctx.soft404,
            cancel=ctx.cancel,
            baseline_body=ctx.baseline_body,
            blind_delay=blind_delay,
            max_blind_params=2,
            active_forms=active_forms,
        )
        checks = build_checks(check_ctx, names=[check_name])
        return await checks[0].run()

    return _run


@pytest.fixture
def sample_report():
    from zerospecter.core.models import (
        Confidence,
        Finding,
        ModuleResult,
        ModuleStatus,
        Observation,
        ScanReport,
        Severity,
    )

    finding = Finding(
        title="Missing Content-Security-Policy header",
        severity=Severity.MEDIUM,
        confidence=Confidence.CERTAIN,
        module="vuln",
        check="security-headers",
        endpoint="http://127.0.0.1:8080/",
        status_code=200,
        evidence="No CSP header. leaked value: DB_PASSWORD=hunter2secret",
        impact="Injected script executes.",
        remediation="Add a CSP.",
        references=["https://owasp.org"],
    )
    critical = Finding(
        title="Exposed sensitive file: /.env",
        severity=Severity.CRITICAL,
        confidence=Confidence.CERTAIN,
        module="files",
        check="sensitive-file",
        endpoint="http://127.0.0.1:8080/.env",
        status_code=200,
        evidence="content signature matched: /^[A-Z]+=/",
        impact="Credentials exposed.",
        remediation="Remove the file.",
    )
    module = ModuleResult(
        module="vuln",
        title="Web Security Assessment",
        status=ModuleStatus.COMPLETED,
        findings=[finding],
    )
    report = ScanReport(
        target="http://127.0.0.1:8080/",
        scan_id="testscan0001",
        completed=True,
        modules=[module],
        findings=[finding, critical],
        observations=[
            Observation(
                kind="port",
                target="127.0.0.1",
                label="8080",
                status="open",
                detail="http-alt",
            )
        ],
        notes=["test note"],
    )
    report.recount()
    return report




# ---------------------------------------------------------------------------
# Injection lab: a deliberately vulnerable app used only by the check tests.
# ---------------------------------------------------------------------------
LAB_INDEX = """<!doctype html>
<html><head><title>Injection Lab</title>
<script src="/lab.js"></script></head>
<body>
<h1>Lab</h1>
<a href="/sqlbool?q=1">boolean</a>
<a href="/sqltime?q=1">time</a>
<a href="/sqlnum?q=1">order by</a>
<a href="/nosql?user=admin">nosql</a>
<a href="/cmd?q=1">cmd</a>
<a href="/fetch?url=/">fetch</a>
<a href="/file?file=readme">file</a>
<a href="/xpath?q=a">xpath</a>
<a href="/ldap?q=a">ldap</a>
<a href="/pollute?q=a">pollute</a>
<a href="/search?q=hello">search</a>
<a href="/sqlerr?q=1">sqlerr</a>
<a href="/redirect?url=/">redirect</a>
<a href="/api/v1/">api v1</a>
<a href="/api/v2/">api v2</a>
<a href="/api/v2/items">api items</a>
<a href="/xml">xml</a>
<form action="/comment" method="post"><input name="body" type="text"></form>
<form action="/upload" method="post" enctype="multipart/form-data"><input name="file" type="file"></form>
</body></html>
"""

LAB_JS = """
var socket = new WebSocket("ws://lab.invalid/socket");
document.getElementById('x').innerHTML = location.hash;
var apiToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.c2lnbmF0dXJlLWhlcmU";
var backend = "http://db.corp.internal:5432/api";
"""


async def _lab_index(request: web.Request) -> web.Response:
    forwarded = request.headers.get("X-Forwarded-Host", "")
    body = LAB_INDEX
    if forwarded:
        body = body.replace("</body>", f"<p><a href='http://{forwarded}/'>home</a></p></body>")
    response = web.Response(text=body, content_type="text/html")
    response.headers["X-Cache"] = "HIT"
    response.headers["Cache-Control"] = "public, max-age=600"
    response.headers["Set-Cookie"] = "JSESSIONID=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA; Path=/"
    return response


async def _lab_js(request: web.Request) -> web.Response:
    return web.Response(text=LAB_JS, content_type="application/javascript")


async def _lab_sql_bool(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'1'='1" in value:
        return web.Response(text="<html><body>results: 3 items found</body></html>", content_type="text/html")
    if "'1'='2" in value:
        return web.Response(text="<html><body>no results</body></html>", content_type="text/html")
    return web.Response(text="<html><body>results: 3 items found</body></html>", content_type="text/html")


async def _lab_sql_time(request: web.Request) -> web.Response:
    value = request.query.get("q", "").lower()
    if "sleep" in value:
        await asyncio.sleep(1.5)
    return web.Response(text="<html><body>ok</body></html>", content_type="text/html")


async def _lab_sql_num(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    match = re.search(r"ORDER BY (\d+)", value, re.IGNORECASE)
    if match and int(match.group(1)) > 3:
        return web.Response(status=500, text="SQL error: Unknown column in order clause")
    return web.Response(text="<html><body>rows</body></html>", content_type="text/html")


async def _lab_nosql(request: web.Request) -> web.Response:
    raw = request.query_string
    if "$ne" in raw or "%24ne" in raw:
        return web.json_response({"ok": True, "user": "admin", "token": "lab-token"})
    return web.json_response({"error": "unauthorised"}, status=401)


async def _lab_cmd(request: web.Request) -> web.Response:
    value = request.query.get("q", "").lower()
    if "sleep" in value:
        await asyncio.sleep(1.5)
    return web.Response(text="<html><body>done</body></html>", content_type="text/html")


async def _lab_fetch(request: web.Request) -> web.Response:
    target = request.query.get("url", "")
    if "127.0.0.1:1" in target or "[::1]:1" in target:
        body = f"<html><body>fetch failed: dial tcp {target}: connect: connection refused</body></html>"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(text="<html><body>fetched</body></html>", content_type="text/html")


async def _lab_file(request: web.Request) -> web.Response:
    value = request.query.get("file", "")
    if ".." in value:
        body = f"<html><body>[Errno 2] No such file or directory: '{value}'</body></html>"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(status=404, text="<html><body>not found</body></html>", content_type="text/html")


async def _lab_xpath(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'" in value:
        return web.Response(status=500, text="XPathEvalError: Invalid expression")
    return web.Response(text="<html><body>node</body></html>", content_type="text/html")


async def _lab_ldap(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "*)" in value:
        return web.Response(status=500, text="javax.naming.InvalidNameException: invalid DN syntax")
    return web.Response(text="<html><body>user</body></html>", content_type="text/html")


async def _lab_sqlerr(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'" in value or '"' in value:
        body = "You have an error in your SQL syntax; check the manual near " + value[:8] + " at line 1"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(text="<html><body>rows</body></html>", content_type="text/html")


async def _lab_redirect(request: web.Request) -> web.Response:
    raise web.HTTPFound(location=request.query.get("url", "/"))


async def _lab_pollute(request: web.Request) -> web.Response:
    values = request.query.getall("q", [])
    return web.Response(text="<html><body>echo: " + " ".join(values) + "</body></html>", content_type="text/html")


async def _lab_cache(request: web.Request) -> web.Response:
    forwarded = request.headers.get("X-Forwarded-Host", "")
    body = f"<html><body><a href='http://{forwarded}/'>home</a></body></html>"
    response = web.Response(text=body, content_type="text/html")
    response.headers["X-Cache"] = "HIT"
    response.headers["Cache-Control"] = "public, max-age=600"
    return response


async def _lab_deser(request: web.Request) -> web.Response:
    response = web.Response(text="<html><body>session</body></html>", content_type="text/html")
    response.headers["Set-Cookie"] = "JSESSIONID=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA; Path=/"
    return response


async def _lab_login_cookie(request: web.Request) -> web.Response:
    response = web.Response(text="<html><body>login</body></html>", content_type="text/html")
    response.headers["Set-Cookie"] = "PHPSESSID=lab123; Path=/; HttpOnly"
    return response


async def _lab_comment(request: web.Request) -> web.Response:
    data = await request.post()
    body = str(data.get("body", ""))
    request.app["comments"].append(body)
    return web.Response(text=f"<html><body>stored: {body}</body></html>", content_type="text/html")


async def _lab_comments_page(request: web.Request) -> web.Response:
    stored = " ".join(request.app["comments"])
    return web.Response(text=f"<html><body>{stored}</body></html>", content_type="text/html")


async def _lab_xml(request: web.Request) -> web.Response:
    body = await request.text()
    if "<!DOCTYPE" in body:
        return web.Response(
            status=500,
            text="XMLSyntaxError: failed to load external entity &quot;file:///zerospecter-nonexistent&quot;",
        )
    return web.Response(text="<ok/>", content_type="application/xml")


async def _lab_graphql(request: web.Request) -> web.Response:
    body = await request.text()
    if "__schema" in body and "zzz" not in body:
        return web.json_response({"data": {"__schema": {"types": [{"name": "Query", "kind": "OBJECT"}]}}})
    if "zzzNotAField" in body:
        return web.json_response(
            {"errors": [{"message": "Cannot query field 'zzzNotAField'. Did you mean '__typename'?"}]}
        )
    return web.json_response({"data": {"__typename": "Query"}})


async def _lab_oauth_authorize(request: web.Request) -> web.Response:
    target = request.query.get("redirect_uri", "/")
    raise web.HTTPFound(location=target)


async def _lab_openid(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "issuer": "https://lab.invalid",
            "authorization_endpoint": "/oauth/authorize",
            "response_types_supported": ["code", "token"],
            "code_challenge_methods_supported": [],
        }
    )


async def _lab_api_v1(request: web.Request) -> web.Response:
    return web.json_response({"version": "1"})


async def _lab_api_v2(request: web.Request) -> web.Response:
    return web.json_response({"version": "2"})


async def _lab_api_post(request: web.Request) -> web.Response:
    payload = await request.json()
    return web.json_response({"received": payload, "role": payload.get("role")})


def build_injection_app() -> web.Application:
    app = web.Application()
    app["comments"] = []
    app.router.add_get("/", _lab_index)
    app.router.add_get("/lab.js", _lab_js)
    app.router.add_get("/sqlbool", _lab_sql_bool)
    app.router.add_get("/sqltime", _lab_sql_time)
    app.router.add_get("/sqlnum", _lab_sql_num)
    app.router.add_get("/nosql", _lab_nosql)
    app.router.add_get("/cmd", _lab_cmd)
    app.router.add_get("/fetch", _lab_fetch)
    app.router.add_get("/file", _lab_file)
    app.router.add_get("/xpath", _lab_xpath)
    app.router.add_get("/ldap", _lab_ldap)
    app.router.add_get("/pollute", _lab_pollute)
    app.router.add_get("/sqlerr", _lab_sqlerr)
    app.router.add_get("/redirect", _lab_redirect)
    app.router.add_get("/search", _reflect)
    app.router.add_get("/cache", _lab_cache)
    app.router.add_get("/deser", _lab_deser)
    app.router.add_get("/login", _lab_login_cookie)
    app.router.add_get("/comments", _lab_comments_page)
    app.router.add_post("/comment", _lab_comment)
    app.router.add_post("/xml", _lab_xml)
    app.router.add_route("*", "/graphql", _lab_graphql)
    app.router.add_get("/oauth/authorize", _lab_oauth_authorize)
    app.router.add_get("/.well-known/openid-configuration", _lab_openid)
    app.router.add_get("/api/v1/", _lab_api_v1)
    app.router.add_get("/api/v2/", _lab_api_v2)
    app.router.add_post("/api/v2/items", _lab_api_post)
    return app


@pytest_asyncio.fixture
async def injection_server():
    app = build_injection_app()
    base, runner, port = await _serve(app)
    yield {"base": base, "port": port, "app": app}
    await runner.cleanup()


def pytest_configure(config):
    os.environ.setdefault("PYTHONHASHSEED", "0")
