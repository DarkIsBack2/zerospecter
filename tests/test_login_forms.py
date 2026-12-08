"""Automated login, canary form submission, typed DOM XSS and click chains.

Everything runs against an aiohttp app on 127.0.0.1 that this file builds; no
test ever touches a third-party site. The browser tests skip themselves when
Playwright or its Chromium build is missing.
"""

from __future__ import annotations

import json
import os

import pytest
from aiohttp import web

from zerospecter.core.auth import AuthError, AuthProfile, load_auth_file
from zerospecter.core.login import LoginConfig, LoginError, http_login, parse_login
from zerospecter.core.runtime import ScanOptions, create_context
from zerospecter.recon.crawl import FormInfo
from zerospecter.recon.forms import (
    FormTarget,
    canary_for,
    classify_form,
    fill_fields,
    plan_submissions,
    submit_forms,
)
from zerospecter.recon.render import BrowserRenderer, RenderOptions, playwright_installed

LOGIN_PAGE = """<!doctype html>
<html><body>
  <form id="login" method="post" action="/login">
    <input name="username" id="username">
    <input name="password" id="password" type="password">
    <button type="submit" id="submit">Sign in</button>
  </form>
  <p id="error">Invalid credentials</p>
</body></html>
"""

WELCOME = '<html><body><h1 id="welcome">Welcome</h1></body></html>'

ECHO = """<!doctype html>
<html><body>
  <form method="post" action="/echo">
    <input name="q" id="q" value="">
    <button type="submit">Search</button>
  </form>
  <div id="out"></div>
  <script id="raw" type="application/json">%(raw)s</script>
  <script>
    const raw = JSON.parse(document.getElementById('raw').textContent);
    %(sink)s
  </script>
</body></html>
"""

CHAIN = """<!doctype html>
<html><body>
  <button id="more" onclick="document.getElementById('extra').style.display='block'">More options</button>
  <div id="extra" style="display:none">
    <button id="details" onclick="fetch('/api/details')">Details</button>
  </div>
</body></html>
"""


async def login_page(request: web.Request) -> web.Response:
    return web.Response(text=LOGIN_PAGE, content_type="text/html")


async def login_submit(request: web.Request) -> web.Response:
    data = await request.post()
    if data.get("username") == "demo" and data.get("password") == "demo-pass":
        response = web.HTTPFound("/app")
        response.set_cookie("session", "fixture", path="/")
        return response
    return web.Response(text=LOGIN_PAGE, status=401, content_type="text/html")


async def app_home(request: web.Request) -> web.Response:
    if "session=fixture" not in request.headers.get("Cookie", ""):
        raise web.HTTPFound("/login")
    return web.Response(text=WELCOME, content_type="text/html")


async def api_login(request: web.Request) -> web.Response:
    payload = await request.json()
    if payload.get("username") == "demo" and payload.get("password") == "demo-pass":
        response = web.json_response({"ok": True})
        response.set_cookie("session", "fixture", path="/")
        return response
    return web.json_response({"ok": False}, status=401)


async def echo(request: web.Request) -> web.Response:
    raw = ""
    sink = "document.getElementById('out').textContent = raw;"
    if request.method == "POST":
        data = await request.post()
        raw = str(data.get("q", ""))
        sink = "document.getElementById('out').innerHTML = raw;"
    return web.Response(
        text=ECHO % {"raw": json.dumps(raw), "sink": sink}, content_type="text/html"
    )


async def chain(request: web.Request) -> web.Response:
    return web.Response(text=CHAIN, content_type="text/html")


async def details(request: web.Request) -> web.Response:
    return web.json_response({"count": 3})


async def submit_target(request: web.Request) -> web.Response:
    data = await request.post()
    return web.json_response({"received": dict(data)})


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/login", login_page)
    app.router.add_post("/login", login_submit)
    app.router.add_get("/app", app_home)
    app.router.add_post("/api/v2/login", api_login)
    app.router.add_get("/echo", echo)
    app.router.add_post("/echo", echo)
    app.router.add_get("/chain", chain)
    app.router.add_get("/api/details", details)
    app.router.add_post("/submit", submit_target)
    return app


async def _serve(app: web.Application):
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return f"http://127.0.0.1:{port}", runner


@pytest.fixture
async def lab():
    base, runner = await _serve(build_app())
    yield base
    await runner.cleanup()


def browser_available() -> bool:
    return playwright_installed() and not os.environ.get("ZEROSPECTER_SKIP_BROWSER_TESTS")


needs_browser = pytest.mark.skipif(
    not browser_available(),
    reason="Playwright/Chromium not installed (pip install 'zerospecter[js]' && playwright install chromium)",
)


def form_config(base: str, **overrides) -> LoginConfig:
    values = {
        "url": f"{base}/login",
        "username": "demo",
        "password": "demo-pass",
        "mode": "form",
    }
    values.update(overrides)
    return LoginConfig(**values)


# -------------------------------------------------------------------------
# login: parsing
# -------------------------------------------------------------------------


def test_parse_login_reads_selectors_and_rejects_unknown_keys():
    config = parse_login(
        {
            "url": "/login",
            "username": "u",
            "password": "p",
            "username_field": "#user",
            "password_field": "input[name=pass]",
            "submit": "#go",
            "mode": "browser",
        },
        "https://example.test",
    )
    assert config.resolve("https://example.test") == "https://example.test/login"
    assert config.submit == "#go"
    with pytest.raises(LoginError):
        parse_login({"url": "/login", "username": "u", "password": "p", "surprise": "x"})


def test_login_config_requires_credentials_and_a_known_mode():
    with pytest.raises(LoginError):
        LoginConfig(url="/login", username="", password="p")
    with pytest.raises(LoginError):
        LoginConfig(url="/login", username="u", password="p", mode="magic")


def test_login_describe_never_contains_the_password():
    config = form_config("http://127.0.0.1:1")
    assert "demo-pass" not in config.describe()
    assert "demo-pass" not in repr(config)
    assert "demo-pass" not in json.dumps(config.redacted())


def test_auth_profile_carries_the_login_block(tmp_path):
    path = tmp_path / "auth.yaml"
    path.write_text(
        "cookies:\n  session: abc\n"
        "login:\n  url: /login\n  username: demo\n  password: demo-pass\n",
        encoding="utf-8",
    )
    profile = load_auth_file(path)
    assert profile.login is not None
    config = profile.login_config("http://127.0.0.1:8099")
    assert config.resolve("http://127.0.0.1:8099").endswith("/login")


def test_auth_file_with_unknown_login_key_is_refused_without_values(tmp_path):
    path = tmp_path / "auth.yaml"
    path.write_text("login:\n  url: /login\n  username: u\n  password: p\n  oops: 1\n", encoding="utf-8")
    profile = load_auth_file(path)
    with pytest.raises(LoginError) as excinfo:
        profile.login_config("http://127.0.0.1:8099")
    assert "p" not in str(excinfo.value).replace("oops", "")


# -------------------------------------------------------------------------
# login: HTTP
# -------------------------------------------------------------------------


async def _context(base: str, **options):
    options.setdefault("lab_mode", True)
    return await create_context(base, ScanOptions(**options))


async def test_form_login_sets_a_session_the_client_can_use(lab):
    ctx = await _context(lab)
    try:
        outcome = await http_login(ctx.http, form_config(lab), lab)
        assert outcome.ok, outcome.describe()
        assert "session" in outcome.cookies
        page = await ctx.http.get(f"{lab}/app")
        assert page.status == 200
        assert "welcome" in page.body.lower()
    finally:
        await ctx.http.close()


async def test_form_login_failure_is_reported_not_ignored(lab):
    ctx = await _context(lab)
    try:
        outcome = await http_login(ctx.http, form_config(lab, password="wrong"), lab)
        assert not outcome.ok
        assert "401" in outcome.error
    finally:
        await ctx.http.close()


async def test_json_login_sets_a_session(lab):
    ctx = await _context(lab)
    try:
        config = form_config(lab, url=f"{lab}/api/v2/login", mode="json")
        outcome = await http_login(ctx.http, config, lab)
        assert outcome.ok, outcome.describe()
        assert outcome.cookies.get("session") == "fixture"
    finally:
        await ctx.http.close()


async def test_create_context_logs_in_before_the_scan(lab, tmp_path):
    path = tmp_path / "auth.yaml"
    path.write_text(
        "login:\n"
        f"  url: {lab}/login\n"
        "  username: demo\n"
        "  password: demo-pass\n",
        encoding="utf-8",
    )
    profile = load_auth_file(path)
    ctx = await create_context(lab, ScanOptions(auth=profile, lab_mode=True))
    try:
        assert ctx.options.login_result is not None
        assert ctx.options.login_result.ok
        assert any(item.kind == "login" for item in ctx.interactions)
        page = await ctx.http.get(f"{lab}/app")
        assert page.status == 200
    finally:
        await ctx.http.close()


# -------------------------------------------------------------------------
# forms: classification and canaries
# -------------------------------------------------------------------------


def test_destructive_forms_and_fields_are_refused():
    base = "http://127.0.0.1:8099"
    delete_path = classify_form(FormInfo(action="/account/delete", method="POST", fields=["x"]), base)
    assert not delete_path.allowed and "path" in delete_path.refused
    delete_field = classify_form(FormInfo(action="/update", method="POST", fields=["delete_all"]), base)
    assert not delete_field.allowed and "field" in delete_field.refused
    password = classify_form(FormInfo(action="/signup", method="POST", fields=["password"]), base)
    assert not password.allowed
    put = classify_form(FormInfo(action="/update", method="PUT", fields=["x"]), base)
    assert not put.allowed


def test_plan_dedupes_caps_and_keeps_refusals_visible():
    base = "http://127.0.0.1:8099"
    forms = [
        FormInfo(action="/submit", method="POST", fields=["q"]),
        FormInfo(action="/submit", method="POST", fields=["q"]),
        FormInfo(action="/other", method="POST", fields=["q"]),
        FormInfo(action="/account/delete", method="POST", fields=["q"]),
    ]
    planned = plan_submissions(forms, base, limit=1)
    allowed = [target for target in planned if target.allowed]
    assert len(allowed) == 1
    assert any(target.refused for target in planned)


def test_canary_values_are_obviously_synthetic():
    assert canary_for("email") == "zs.canary@example.invalid"
    assert canary_for("q").startswith("zs-canary")
    target = FormTarget(url="http://127.0.0.1:8099/submit", method="POST", fields=["email", "q"])
    values = fill_fields(target)
    assert values["email"].endswith(".invalid")
    assert values["q"].startswith("zs-canary")


async def test_submit_forms_sends_canaries_and_records_them(lab):
    ctx = await _context(lab)
    try:
        target = classify_form(FormInfo(action="/submit", method="POST", fields=["q"]), lab)
        results = await submit_forms(ctx.http, [target], delay=0)
        assert results[0].sent
        assert results[0].status == 200
        assert results[0].fields["q"].startswith("zs-canary")
        assert "q" in results[0].redacted()["fields"]
    finally:
        await ctx.http.close()


async def test_submit_forms_never_touches_a_refused_form(lab):
    ctx = await _context(lab)
    try:
        target = classify_form(FormInfo(action="/account/delete", method="POST", fields=["q"]), lab)
        results = await submit_forms(ctx.http, [target], delay=0)
        assert results[0].refused
        assert not results[0].sent
        assert results[0].status == 0
    finally:
        await ctx.http.close()


# -------------------------------------------------------------------------
# browser: typed DOM XSS and click chains
# -------------------------------------------------------------------------


@needs_browser
async def test_typed_probe_executes_on_the_unsafe_page(lab):
    ctx = await _context(lab)
    renderer = BrowserRenderer(
        ctx.scope,
        RenderOptions(typed_probe=True, allow_submit=True, settle=0.2, timeout=20.0),
        state=ctx.state,
        cancel=ctx.cancel,
    )
    try:
        await renderer.start()
        outcome = await renderer.probe_typed(f"{lab}/echo", "tmarker1", allow_submit=True)
        assert outcome.filled == 1
        assert outcome.submitted
        assert outcome.executed, outcome.describe()
    finally:
        await renderer.close()
        await ctx.http.close()


@needs_browser
async def test_typed_probe_stays_quiet_on_the_safe_page(lab):
    ctx = await _context(lab)
    renderer = BrowserRenderer(
        ctx.scope,
        RenderOptions(typed_probe=True, allow_submit=True, settle=0.2, timeout=20.0),
        state=ctx.state,
        cancel=ctx.cancel,
    )
    try:
        await renderer.start()
        outcome = await renderer.probe_typed(f"{lab}/echo", "tmarker2", allow_submit=False)
        assert outcome.filled == 1
        assert not outcome.submitted
        assert not outcome.executed
    finally:
        await renderer.close()
        await ctx.http.close()


@needs_browser
async def test_click_chains_reach_a_control_behind_a_click(lab):
    ctx = await _context(lab)
    renderer = BrowserRenderer(
        ctx.scope,
        RenderOptions(explore=True, explore_clicks=3, explore_depth=2, settle=0.2, timeout=20.0),
        state=ctx.state,
        cancel=ctx.cancel,
    )
    try:
        await renderer.start()
        actions = await renderer.explore(f"{lab}/chain")
        deep = [action for action in actions if action.depth == 2 and action.dom]
        assert deep, [action.label for action in actions]
        assert any("Details" in action.label for action in deep)
        assert any(
            "/api/details" in request.url for action in deep for request in action.requests
        )
    finally:
        await renderer.close()
        await ctx.http.close()
