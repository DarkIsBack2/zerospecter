"""Authenticated scanning: profile parsing, transport wiring and leak checks.

Every test runs against a local aiohttp server that refuses unauthenticated
requests, so "the session works" is proven by a 200, not by a config value.
"""

from __future__ import annotations

import json

import pytest
from aiohttp import web

from zerospecter.core.auth import (
    AuthError,
    AuthProfile,
    load_auth_file,
    parse_cookie_string,
    parse_header_string,
    profile_from_cli,
    resolve_auth,
)
from zerospecter.core.runtime import ScanOptions, create_context
from zerospecter.recon.render import RenderOptions, playwright_installed

SESSION_COOKIE = "session=letmein-42"
BEARER = "Bearer token-abc123"


# -------------------------------------------------------------------------
# parsing
# -------------------------------------------------------------------------


def test_parse_cookie_string_keeps_values():
    cookies = parse_cookie_string("session=abc; csrf=x=y; broken; =empty")
    assert cookies == {"session": "abc", "csrf": "x=y"}


def test_parse_header_string_requires_a_colon():
    assert parse_header_string("X-Api-Key: secret") == ("X-Api-Key", "secret")
    with pytest.raises(AuthError):
        parse_header_string("no-colon-here")


def test_profile_merges_cookies_into_one_header():
    profile = AuthProfile(headers={"Authorization": BEARER}, cookies={"session": "abc", "csrf": "d"})
    headers = profile.http_headers()
    assert headers["Authorization"] == BEARER
    assert headers["Cookie"] == "session=abc; csrf=d"


def test_profile_keeps_an_existing_cookie_header():
    profile = AuthProfile(headers={"Cookie": "a=1"}, cookies={"b": "2"})
    assert profile.http_headers()["Cookie"] == "a=1; b=2"


def test_describe_never_includes_values():
    profile = AuthProfile(headers={"Authorization": BEARER}, cookies={"session": "abc"}, source="auth.yaml")
    described = profile.describe()
    assert "1 header(s)" in described and "1 cookie(s)" in described and "auth.yaml" in described
    assert "token-abc123" not in described and "abc" not in described
    assert "token-abc123" not in repr(profile)


def test_redacted_names_only():
    profile = AuthProfile(headers={"Authorization": BEARER}, cookies={"session": "abc"})
    assert profile.redacted_names() == {"headers": ["Authorization"], "cookies": ["session"]}


def test_browser_cookies_are_scoped_to_the_target():
    profile = AuthProfile(cookies={"session": "abc"})
    cookies = profile.browser_cookies("https://app.example.test/login")
    assert cookies[0]["domain"] == "app.example.test"
    assert cookies[0]["secure"] is True
    assert profile.browser_cookies("") == []


# -------------------------------------------------------------------------
# loading from a file / the environment
# -------------------------------------------------------------------------


def test_load_yaml_profile(tmp_path):
    path = tmp_path / "auth.yaml"
    path.write_text(
        "headers:\n  Authorization: 'Bearer token-abc123'\ncookies:\n  session: abc\n",
        encoding="utf-8",
    )
    profile = load_auth_file(path)
    assert profile.headers["Authorization"] == BEARER
    assert profile.cookies["session"] == "abc"
    assert profile.source == str(path)


def test_load_json_profile_with_cookie_string(tmp_path):
    path = tmp_path / "auth.json"
    path.write_text(json.dumps({"cookie": SESSION_COOKIE, "authorization": BEARER}), encoding="utf-8")
    profile = load_auth_file(path)
    assert profile.cookies == {"session": "letmein-42"}
    assert profile.headers["Authorization"] == BEARER


def test_unknown_keys_and_empty_files_are_rejected(tmp_path):
    bad = tmp_path / "auth.yaml"
    bad.write_text("tokens:\n  a: b\n", encoding="utf-8")
    with pytest.raises(AuthError) as excinfo:
        load_auth_file(bad)
    assert "unknown key" in str(excinfo.value)
    assert "b" not in str(excinfo.value)  # never echo a value

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(AuthError):
        load_auth_file(empty)

    missing = tmp_path / "nope.yaml"
    with pytest.raises(AuthError):
        load_auth_file(missing)


def test_cli_profile_from_flags():
    profile = profile_from_cli(["X-Api-Key: k1"], "session=abc")
    assert profile.headers == {"X-Api-Key": "k1"}
    assert profile.cookies == {"session": "abc"}
    assert profile_from_cli(None, None) is None


def test_resolve_auth_prefers_flags_over_environment(tmp_path):
    path = tmp_path / "auth.yaml"
    path.write_text("cookies:\n  session: from-file\n", encoding="utf-8")
    profile = resolve_auth(
        path=str(path),
        header_lines=["Authorization: Bearer from-flag"],
        cookie_string="session=from-flag",
        environ={},
    )
    assert profile.cookies["session"] == "from-flag"
    assert profile.headers["Authorization"] == "Bearer from-flag"


def test_resolve_auth_from_environment_only():
    profile = resolve_auth(environ={"ZEROSPECTER_COOKIE": SESSION_COOKIE})
    assert profile.cookies == {"session": "letmein-42"}
    profile = resolve_auth(environ={"ZEROSPECTER_AUTH_HEADER": f"Authorization: {BEARER}"})
    assert profile.headers["Authorization"] == BEARER
    assert resolve_auth(environ={}) is None


# -------------------------------------------------------------------------
# wiring: HTTP client and browser
# -------------------------------------------------------------------------


async def _guarded(request: web.Request) -> web.Response:
    cookie = request.headers.get("Cookie", "")
    authorization = request.headers.get("Authorization", "")
    if "session=letmein-42" not in cookie or authorization != BEARER:
        return web.json_response({"ok": False}, status=401)
    return web.json_response({"ok": True})


async def _whoami(request: web.Request) -> web.Response:
    return web.json_response({"cookie": request.headers.get("Cookie", "")})


async def _page(request: web.Request) -> web.Response:
    return web.Response(
        text=(
            "<!doctype html><html><body><div id='out'>loading</div>"
            "<script>fetch('/whoami').then(r => r.json()).then(d => {"
            "document.getElementById('out').textContent = d.cookie;});</script>"
            "</body></html>"
        ),
        content_type="text/html",
    )


def build_guarded_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", _page)
    app.router.add_get("/api/private", _guarded)
    app.router.add_get("/whoami", _whoami)
    return app


async def _serve(app: web.Application):
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return f"http://127.0.0.1:{port}", runner


@pytest.fixture
async def guarded_server():
    base, runner = await _serve(build_guarded_app())
    yield {"base": base}
    await runner.cleanup()


def _auth_profile() -> AuthProfile:
    return AuthProfile(headers={"Authorization": BEARER}, cookies={"session": "letmein-42"}, source="test")


async def test_http_client_without_a_session_is_refused(guarded_server):
    options = ScanOptions(lab_mode=True, rate=500.0, timeout=5.0, retries=0)
    ctx = await create_context(guarded_server["base"], options)
    try:
        result = await ctx.http.get(f"{guarded_server['base']}/api/private")
        assert result.status == 401
    finally:
        await ctx.http.close()


async def test_http_client_with_a_session_is_authorised(guarded_server):
    options = ScanOptions(lab_mode=True, rate=500.0, timeout=5.0, retries=0)
    options.auth = _auth_profile()
    ctx = await create_context(guarded_server["base"], options)
    try:
        result = await ctx.http.get(f"{guarded_server['base']}/api/private")
        assert result.status == 200
        assert "token-abc123" not in json.dumps(ctx.options.model_dump(mode="json"))
        assert ctx.options.auth_source.startswith("1 header(s) + 1 cookie(s)")
    finally:
        await ctx.http.close()


@pytest.mark.skipif(not playwright_installed(), reason="Playwright/Chromium not installed")
async def test_the_session_reaches_the_browser(guarded_server):
    from zerospecter.recon.render import BrowserRenderer

    options = ScanOptions(lab_mode=True, rate=500.0, timeout=15.0, retries=0)
    options.auth = _auth_profile()
    ctx = await create_context(guarded_server["base"], options)
    render_options = RenderOptions.from_scan_options(options)
    assert render_options.auth is not None
    renderer = BrowserRenderer(ctx.scope, render_options, state=ctx.state, cancel=ctx.cancel)
    try:
        page = await renderer.render(guarded_server["base"] + "/")
        assert page.html, page.error
        assert "letmein-42" in page.html  # the page fetched /whoami with the cookie
        assert any("whoami" in request.url for request in page.requests)
    finally:
        await renderer.close()
        await ctx.http.close()


def test_auth_is_excluded_from_the_report_snapshot():
    options = ScanOptions(auth=_auth_profile())
    dumped = json.dumps(options.model_dump(mode="json"))
    assert "token-abc123" not in dumped and "letmein-42" not in dumped
    assert "auth_source" in dumped


def test_cli_exposes_the_auth_flags():
    from typer.testing import CliRunner

    from zerospecter.cli import app

    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    for flag in ("--auth-file", "--header", "--cookie", "--js-explore", "--js-probe"):
        assert flag in result.stdout


def test_cli_rejects_a_broken_auth_file(tmp_path):
    from typer.testing import CliRunner

    from zerospecter.cli import app

    bad = tmp_path / "auth.yaml"
    bad.write_text("nonsense: true\n", encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["example.com", "--auth-file", str(bad), "--yes", "--i-have-authorization"],
    )
    assert result.exit_code == 2
    assert "auth:" in result.stdout
