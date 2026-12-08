"""Prove that the detection engine works, with no test dependencies.

Starts a deliberately vulnerable lab in-process, runs every payload-driven check
against it, then runs the same checks against a benign server and prints a table:

    python3 tools/verify_detection.py          (or: bash start --verify-detection)

Only the runtime dependencies are used (aiohttp, rich). No pytest, no network.
"""

from __future__ import annotations


# Running a script from tools/ needs the repository root importable.
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aiohttp import web  # noqa: E402

from zerospecter.checks import CheckContext, build_checks  # noqa: E402
from zerospecter.core.runtime import ScanOptions  # noqa: E402
from zerospecter.core.runtime import create_context  # noqa: E402
from zerospecter.recon.crawl import Crawler  # noqa: E402
from zerospecter.recon.crawl import dedupe_parameters, extract_query_params  # noqa: E402

CHECKS = (
    "reflected-input", "sql-error-disclosure", "sql-boolean-blind", "sql-time-blind",
    "sql-union-candidate", "command-injection", "ssrf", "path-traversal",
    "xpath-injection", "ldap-injection", "nosql-injection", "open-redirect",
    "host-header-injection", "secret-in-response", "web-cache-misconfiguration",
    "parameter-pollution", "csrf-protection", "insecure-deserialization",
    "graphql-security", "api-inventory", "template-probes", "xxe",
)

# ---------------------------------------------------------------------------
# The vulnerable lab
# ---------------------------------------------------------------------------
LAB_INDEX = """<!doctype html>
<html><head><title>ZeroSpecter Lab</title><script src="/lab.js"></script></head>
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
<form action="/upload" method="post"><input name="file" type="file"></form>
</body></html>
"""

LAB_JS = """
var socket = new WebSocket("ws://lab.invalid/socket");
document.getElementById('x').innerHTML = location.hash;
var apiToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.c2lnbmF0dXJlLWhlcmU";
var backend = "http://db.corp.internal:5432/api";
"""


async def _index(request: web.Request) -> web.Response:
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


async def _sqlbool(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'1'='1" in value:
        return web.Response(text="<html><body>results: 3 items</body></html>", content_type="text/html")
    if "'1'='2" in value:
        return web.Response(text="<html><body>no results</body></html>", content_type="text/html")
    return web.Response(text="<html><body>results: 3 items</body></html>", content_type="text/html")


async def _sqltime(request: web.Request) -> web.Response:
    if "sleep" in request.query.get("q", "").lower():
        await asyncio.sleep(1.5)
    return web.Response(text="<html><body>ok</body></html>", content_type="text/html")


async def _sqlnum(request: web.Request) -> web.Response:
    import re

    value = request.query.get("q", "")
    match = re.search(r"ORDER BY (\d+)", value, re.IGNORECASE)
    if match and int(match.group(1)) > 3:
        return web.Response(status=500, text="SQL error: Unknown column in order clause")
    return web.Response(text="<html><body>rows</body></html>", content_type="text/html")


async def _sqlerr(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    if "'" in value or '"' in value:
        body = "You have an error in your SQL syntax; check the manual near " + value[:8] + " at line 1"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(text="<html><body>rows</body></html>", content_type="text/html")


async def _nosql(request: web.Request) -> web.Response:
    raw = request.query_string
    if "$ne" in raw or "%24ne" in raw:
        return web.json_response({"ok": True, "user": "admin"})
    return web.json_response({"error": "unauthorised"}, status=401)


async def _cmd(request: web.Request) -> web.Response:
    if "sleep" in request.query.get("q", "").lower():
        await asyncio.sleep(1.5)
    return web.Response(text="<html><body>done</body></html>", content_type="text/html")


async def _fetch(request: web.Request) -> web.Response:
    target = request.query.get("url", "")
    if ":1/" in target or target.endswith(":1"):
        body = f"<html><body>fetch failed: dial tcp {target}: connect: connection refused</body></html>"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(text="<html><body>fetched</body></html>", content_type="text/html")


async def _file(request: web.Request) -> web.Response:
    value = request.query.get("file", "")
    if ".." in value:
        body = f"<html><body>[Errno 2] No such file or directory: '{value}'</body></html>"
        return web.Response(text=body, content_type="text/html", status=500)
    return web.Response(status=404, text="<html><body>not found</body></html>", content_type="text/html")


async def _xpath(request: web.Request) -> web.Response:
    if "'" in request.query.get("q", ""):
        return web.Response(status=500, text="XPathEvalError: Invalid expression")
    return web.Response(text="<html><body>node</body></html>", content_type="text/html")


async def _ldap(request: web.Request) -> web.Response:
    if "*)" in request.query.get("q", ""):
        return web.Response(status=500, text="javax.naming.InvalidNameException: invalid DN syntax")
    return web.Response(text="<html><body>user</body></html>", content_type="text/html")


async def _pollute(request: web.Request) -> web.Response:
    values = request.query.getall("q", [])
    return web.Response(text="<html><body>echo: " + " ".join(values) + "</body></html>",
                        content_type="text/html")


async def _search(request: web.Request) -> web.Response:
    value = request.query.get("q", "")
    return web.Response(text=f"<html><body><div>{value}</div></body></html>", content_type="text/html")


async def _redirect(request: web.Request) -> web.Response:
    raise web.HTTPFound(location=request.query.get("url", "/"))


async def _cache(request: web.Request) -> web.Response:
    forwarded = request.headers.get("X-Forwarded-Host", "")
    response = web.Response(text=f"<html><body><a href='http://{forwarded}/'>home</a></body></html>",
                            content_type="text/html")
    response.headers["X-Cache"] = "HIT"
    response.headers["Cache-Control"] = "public, max-age=600"
    return response


async def _deser(request: web.Request) -> web.Response:
    response = web.Response(text="<html><body>session</body></html>", content_type="text/html")
    response.headers["Set-Cookie"] = "JSESSIONID=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA; Path=/"
    return response


async def _comment(request: web.Request) -> web.Response:
    data = await request.post()
    body = str(data.get("body", ""))
    request.app["comments"].append(body)
    return web.Response(text=f"<html><body>stored: {body}</body></html>", content_type="text/html")


async def _comments(request: web.Request) -> web.Response:
    return web.Response(text="<html><body>" + " ".join(request.app["comments"]) + "</body></html>",
                        content_type="text/html")


async def _xml(request: web.Request) -> web.Response:
    body = await request.text()
    if "<!DOCTYPE" in body:
        return web.Response(status=500, text="XMLSyntaxError: failed to load external entity")
    return web.Response(text="<ok/>", content_type="application/xml")


async def _graphql(request: web.Request) -> web.Response:
    body = await request.text()
    if "__schema" in body and "zzz" not in body:
        return web.json_response({"data": {"__schema": {"types": [{"name": "Query", "kind": "OBJECT"}]}}})
    if "zzzNotAField" in body:
        return web.json_response({"errors": [{"message": "Did you mean '__typename'?"}]})
    return web.json_response({"data": {"__typename": "Query"}})


async def _oauth_authorize(request: web.Request) -> web.Response:
    raise web.HTTPFound(location=request.query.get("redirect_uri", "/"))


async def _openid(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "issuer": "https://lab.invalid",
            "authorization_endpoint": "/oauth/authorize",
            "response_types_supported": ["code", "token"],
            "code_challenge_methods_supported": [],
        }
    )


async def _api(request: web.Request) -> web.Response:
    return web.json_response({"version": "2"})


async def _api_post(request: web.Request) -> web.Response:
    payload = await request.json()
    return web.json_response({"received": payload, "role": payload.get("role")})


def build_lab() -> web.Application:
    app = web.Application()
    app["comments"] = []
    app.router.add_get("/", _index)
    app.router.add_get("/lab.js", _lab_js)
    app.router.add_get("/sqlbool", _sqlbool)
    app.router.add_get("/sqltime", _sqltime)
    app.router.add_get("/sqlnum", _sqlnum)
    app.router.add_get("/sqlerr", _sqlerr)
    app.router.add_get("/nosql", _nosql)
    app.router.add_get("/cmd", _cmd)
    app.router.add_get("/fetch", _fetch)
    app.router.add_get("/file", _file)
    app.router.add_get("/xpath", _xpath)
    app.router.add_get("/ldap", _ldap)
    app.router.add_get("/pollute", _pollute)
    app.router.add_get("/search", _search)
    app.router.add_get("/redirect", _redirect)
    app.router.add_get("/cache", _cache)
    app.router.add_get("/deser", _deser)
    app.router.add_get("/comments", _comments)
    app.router.add_post("/comment", _comment)
    app.router.add_post("/xml", _xml)
    app.router.add_route("*", "/graphql", _graphql)
    app.router.add_get("/oauth/authorize", _oauth_authorize)
    app.router.add_get("/.well-known/openid-configuration", _openid)
    app.router.add_get("/api/v1/", _api)
    app.router.add_get("/api/v2/", _api)
    app.router.add_post("/api/v2/items", _api_post)
    return app


# ---------------------------------------------------------------------------
# The benign control server: a well-behaved static site
# ---------------------------------------------------------------------------
BENIGN_HTML = """<!doctype html>
<html><head><title>Benign</title></head>
<body><h1>Nothing to see</h1><a href="/about">About</a>
<form action="/contact" method="get"><input name="q"></form></body></html>
"""


async def _benign_index(request: web.Request) -> web.Response:
    response = web.Response(text=BENIGN_HTML, content_type="text/html")
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


async def _benign_about(request: web.Request) -> web.Response:
    return web.Response(text="<html><body>About us</body></html>", content_type="text/html")


def build_benign() -> web.Application:
    app = web.Application()
    app.router.add_get("/", _benign_index)
    app.router.add_get("/about", _benign_about)
    return app


async def _serve(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return runner, f"http://127.0.0.1:{port}/"


async def _run_check(name: str, base: str) -> list:
    ctx = await create_context(
        base,
        ScanOptions(lab_mode=True, rate=500, threads=10, timeout=5, retries=0, ports="80"),
    )
    try:
        await ctx.calibrate_soft404()
        crawl = await Crawler(ctx.http, ctx.base_url, max_pages=3, max_scripts=3).crawl()
        params = list(extract_query_params(ctx.base_url))
        for link in crawl.links[:40]:
            params.extend(extract_query_params(link))
        baseline = await ctx.http.get(ctx.base_url)
        check_ctx = CheckContext(
            http=ctx.http,
            base_url=ctx.base_url,
            state=ctx.state,
            crawl=crawl,
            params=dedupe_parameters(params),
            soft404=ctx.soft404,
            cancel=ctx.cancel,
            baseline_body=baseline.body or "",
            blind_delay=1.0,
            max_blind_params=2,
            active_forms=True,
            concurrency=10,
        )
        return await build_checks(check_ctx, names=[name])[0].run()
    finally:
        await ctx.http.close()


async def main() -> int:
    lab_runner, lab = await _serve(build_lab())
    benign_runner, benign = await _serve(build_benign())
    try:
        print()
        print(f"{'check':26} {'lab':>4} {'benign':>7}  evidence")
        print("-" * 100)
        fired = 0
        false_positives = 0
        for name in CHECKS:
            lab_findings = await _run_check(name, lab)
            benign_findings = await _run_check(name, benign)
            if lab_findings:
                fired += 1
            if benign_findings:
                false_positives += 1
            sample = lab_findings[0].evidence[:54] if lab_findings else "-"
            print(f"{name:26} {len(lab_findings):>4} {len(benign_findings):>7}  {sample}")
        print("-" * 100)
        print(f"{fired}/{len(CHECKS)} checks fired on the vulnerable lab")
        print(f"{false_positives}/{len(CHECKS)} reported anything on the benign control server")
        return 0 if fired == len(CHECKS) and false_positives == 0 else 1
    finally:
        await lab_runner.cleanup()
        await benign_runner.cleanup()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
