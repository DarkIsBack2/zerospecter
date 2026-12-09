"""JavaScript rendering: surface merge, scope policy and a provable DOM gain.

The browser tests use a local fixture application whose links, forms and API
calls exist **only after** its script runs. Nothing here ever touches a
third-party site: every URL is served by an aiohttp app on 127.0.0.1.

The rendering tests skip themselves when Playwright or its Chromium build is not
installed, so the suite still passes on a machine without the optional extra:

    pip install 'zerospecter[js]' && playwright install chromium
"""

from __future__ import annotations

import io
import os

import pytest
from aiohttp import web

from zerospecter.core.runtime import ScanOptions
from zerospecter.recon import render as render_module
from zerospecter.recon.crawl import CrawlResult, normalise_url
from zerospecter.recon.render import (
    BrowserRenderer,
    CapturedRequest,
    RenderedPage,
    RenderOptions,
    RenderReport,
    RenderUnavailable,
    playwright_installed,
)
from zerospecter.recon.surface import build_surface, merge_rendered, render_into_crawl

# -------------------------------------------------------------------------
# fixture application: a page that does not exist until JavaScript runs
# -------------------------------------------------------------------------

SHELL_HTML = """<!doctype html>
<html><head><title>Fixture SPA</title></head>
<body>
  <div id="app">loading…</div>
  <script src="/assets/app.js"></script>
</body></html>
"""

APP_JS = """
async function boot() {
  const response = await fetch('/api/v1/items?tenant=acme');
  const payload = await response.json();
  const app = document.getElementById('app');
  app.innerHTML = '<a href="/dashboard?view=full">Dashboard</a>'
    + '<form action="/api/login" method="post"><input name="username"></form>'
    + '<div id="token">' + payload.token + '</div>';
  const endpoint = "/api/v2/internal/export";
  window.__endpoint = endpoint;
}
boot();
"""

TOKEN = "sk_live_51H8xQ2eZvKYlo2CfixtureOnly0000"


async def _shell(request: web.Request) -> web.Response:
    return web.Response(text=SHELL_HTML, content_type="text/html")


async def _app_js(request: web.Request) -> web.Response:
    return web.Response(text=APP_JS, content_type="application/javascript")


async def _api_items(request: web.Request) -> web.Response:
    return web.json_response({"items": [1, 2, 3], "token": TOKEN})


async def _dashboard(request: web.Request) -> web.Response:
    return web.Response(text="<html><body>dashboard</body></html>", content_type="text/html")


def build_fixture_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", _shell)
    app.router.add_get("/assets/app.js", _app_js)
    app.router.add_get("/api/v1/items", _api_items)
    app.router.add_get("/dashboard", _dashboard)
    return app


async def _serve(app: web.Application):
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    return f"http://127.0.0.1:{port}", runner


@pytest.fixture
async def spa_server():
    app = build_fixture_app()
    base, runner = await _serve(app)
    yield {"base": base, "app": app}
    await runner.cleanup()


def browser_available() -> bool:
    return playwright_installed() and not os.environ.get("ZEROSPECTER_SKIP_BROWSER_TESTS")


needs_browser = pytest.mark.skipif(
    not browser_available(),
    reason="Playwright/Chromium not installed (pip install 'zerospecter[js]' && playwright install chromium)",
)


# -------------------------------------------------------------------------
# unit: options, records, merging
# -------------------------------------------------------------------------


def test_render_options_clamp_hostile_values():
    options = RenderOptions(max_pages=0, timeout=0.01, settle=-5, request_budget=1)
    assert options.max_pages == 1
    assert options.timeout == 1.0
    assert options.settle == 0.0
    assert options.request_budget == 10
    assert RenderOptions(max_pages=999).max_pages == 25


def test_render_options_come_from_scan_options():
    scan = ScanOptions(
        js_render=True,
        js_render_pages=3,
        js_render_timeout=12.0,
        js_render_wait=0.5,
        js_render_third_party=True,
        js_render_request_budget=120,
    )
    options = RenderOptions.from_scan_options(scan)
    assert (options.max_pages, options.timeout, options.settle) == (3, 12.0, 0.5)
    assert options.allow_third_party is True
    assert options.request_budget == 120


def test_javascript_rendering_is_off_by_default():
    assert ScanOptions().js_render is False


def test_captured_request_flags():
    api = CapturedRequest(method="GET", url="http://x/api", resource_type="xhr", status=200)
    assert api.is_api and not api.blocked
    blocked = CapturedRequest(method="GET", url="http://x/a.js", blocked_reason="out of scope")
    assert blocked.blocked
    assert blocked.to_dict()["blocked"] == "out of scope"


def test_normalise_url_keeps_same_origin_only():
    base = "http://127.0.0.1:8000/"
    assert normalise_url(base, "/dashboard?view=full") == "http://127.0.0.1:8000/dashboard?view=full"
    assert normalise_url(base, "https://example.com/x") is None
    assert normalise_url(base, "/logo.png") is None


def test_merge_rendered_adds_the_post_render_surface():
    crawl = CrawlResult(base_url="http://127.0.0.1:8000/")
    crawl.links = ["http://127.0.0.1:8000/server-side"]
    page = RenderedPage(
        url="http://127.0.0.1:8000/",
        final_url="http://127.0.0.1:8000/",
        status=200,
        html=(
            '<a href="/dashboard?view=full">d</a>'
            '<form action="/api/login" method="post"><input name="username"></form>'
            '<!-- built at runtime -->'
            '<script>var u = "/api/v2/internal/export";</script>'
        ),
        requests=[
            CapturedRequest("GET", "http://127.0.0.1:8000/api/v1/items?tenant=acme", "xhr", 200),
            CapturedRequest("GET", "http://evil.invalid/track", "xhr", None, "outside scope"),
            CapturedRequest("GET", "http://127.0.0.1:8000/assets/logo.png", "image", 200),
        ],
    )
    stats = merge_rendered(crawl, RenderReport(pages=[page]))

    assert crawl.rendered_html["http://127.0.0.1:8000/"] == page.html
    # Rendered links come first so the "first N links" slices cannot drop them.
    assert crawl.links[0] == "http://127.0.0.1:8000/dashboard?view=full"
    assert "http://127.0.0.1:8000/server-side" in crawl.links
    assert any(form.action == "/api/login" and form.fields == ["username"] for form in crawl.forms)
    assert "built at runtime" in crawl.comments
    assert "http://127.0.0.1:8000/api/v2/internal/export" in crawl.js_endpoints
    assert "http://127.0.0.1:8000/api/v1/items?tenant=acme" in crawl.rendered_requests
    assert not any("evil.invalid" in url for url in crawl.rendered_requests)
    assert not any(url.endswith("logo.png") for url in crawl.links)
    assert stats.pages == 1
    assert stats.params >= 2  # view, tenant


def test_merge_ignores_pages_that_never_rendered():
    crawl = CrawlResult(base_url="http://127.0.0.1:8000/")
    page = RenderedPage(url="http://127.0.0.1:8000/", error="navigation timed out")
    stats = merge_rendered(crawl, RenderReport(pages=[page]))
    assert stats.pages == 0
    assert crawl.rendered_html == {}
    assert crawl.links == []


async def test_scope_policy_blocks_out_of_scope_hosts(make_ctx, spa_server):
    ctx = await make_ctx(spa_server["base"], calibrate=False)
    renderer = BrowserRenderer(ctx.scope, RenderOptions())
    decision = await renderer._allow("http://localhost:1/tracker.js")
    assert decision.allowed is False
    assert "outside the configured scope" in decision.reason

    class FakeRequest:
        method = "GET"
        url = "http://localhost:1/tracker.js"
        resource_type = "script"

    blocked: list[CapturedRequest] = []
    renderer._blocked = blocked
    renderer._record_blocked(FakeRequest(), "outside the configured scope")
    assert blocked[0].blocked_reason == "outside the configured scope"


async def test_render_is_skipped_when_playwright_is_missing(make_ctx, spa_server, monkeypatch):
    monkeypatch.setattr(render_module, "playwright_installed", lambda: False)
    monkeypatch.setattr("zerospecter.recon.surface.playwright_installed", lambda: False)
    ctx = await make_ctx(spa_server["base"], js_render=True, calibrate=False)

    report = await render_into_crawl(ctx, CrawlResult(base_url=ctx.base_url))
    assert "Playwright is not installed" in report.error
    assert "playwright install chromium" in report.error
    assert any("JavaScript rendering skipped" in note for note in ctx.notes)


async def test_plain_crawl_does_not_render(make_ctx, spa_server, monkeypatch):
    """Default behaviour: no browser, no rendered surface, exactly as before."""

    def explode(*args, **kwargs):  # pragma: no cover - only runs if wired wrongly
        raise AssertionError("the renderer must not run without --js-render")

    monkeypatch.setattr("zerospecter.recon.surface.render_into_crawl", explode)
    ctx = await make_ctx(spa_server["base"], calibrate=False)
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    assert crawl.rendered_html == {}
    assert crawl.rendered_requests == []
    assert any(url.endswith("/assets/app.js") for url in crawl.scripts)


# -------------------------------------------------------------------------
# browser: the improvement has to be visible in the crawl surface
# -------------------------------------------------------------------------


@needs_browser
async def test_javascript_rendering_finds_the_post_render_surface(make_ctx, spa_server):
    ctx = await make_ctx(
        spa_server["base"],
        calibrate=False,
        js_render=True,
        js_render_pages=2,
        js_render_timeout=20.0,
        js_render_wait=0.2,
    )
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)

    assert crawl.rendered_html, "the page should have been rendered"
    rendered = next(iter(crawl.rendered_html.values()))
    assert "loading" not in rendered or "Dashboard" in rendered
    assert 'id="token"' in rendered, "rendered DOM must contain what the script built"
    assert TOKEN in rendered

    assert any("/dashboard?view=full" in url for url in crawl.links)
    assert any(form.action == "/api/login" for form in crawl.forms)
    assert any("tenant=acme" in url for url in crawl.rendered_requests)
    assert any("api/v2/internal/export" in endpoint for endpoint in crawl.js_endpoints)
    assert any("JavaScript rendering" in note for note in ctx.notes)


@needs_browser
async def test_javascript_rendering_can_be_switched_off(make_ctx, spa_server):
    """Same fixture, same crawl, no browser: the surface is genuinely smaller."""
    ctx = await make_ctx(spa_server["base"], calibrate=False, js_render=False)
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    assert crawl.rendered_html == {}
    assert not any("/dashboard" in url for url in crawl.links)
    assert not any(form.action == "/api/login" for form in crawl.forms)


@needs_browser
async def test_rendered_dom_feeds_the_secret_check(make_ctx, spa_server):
    """A token that only exists after JavaScript runs is now found by the checks."""
    from zerospecter.checks import CheckContext, build_checks
    from zerospecter.recon.crawl import dedupe_parameters, extract_query_params

    ctx = await make_ctx(
        spa_server["base"],
        calibrate=False,
        js_render=True,
        js_render_pages=1,
        js_render_timeout=20.0,
        js_render_wait=0.2,
    )
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    baseline = await ctx.http.get(ctx.base_url)
    ctx.baseline_body = baseline.body or ""

    check_ctx = CheckContext(
        http=ctx.http,
        base_url=ctx.base_url,
        state=ctx.state,
        crawl=crawl,
        params=dedupe_parameters(extract_query_params(ctx.base_url)),
        soft404=ctx.soft404,
        cancel=ctx.cancel,
        baseline_body=ctx.baseline_body,
    )
    findings = await build_checks(check_ctx, names=["secret-in-response"])[0].run()
    assert any(TOKEN[:12] in finding.evidence or "token" in finding.title.lower() for finding in findings)


@needs_browser
async def test_out_of_scope_subresource_is_never_fetched(make_ctx, spa_server, tmp_path):
    """The browser may not widen scope: an off-host script is aborted, not fetched."""
    shell = SHELL_HTML.replace(
        "<script src=\"/assets/app.js\"></script>",
        "<script src=\"/assets/app.js\"></script><script src=\"http://localhost:9/tracker.js\"></script>",
    )

    async def _shell(request: web.Request) -> web.Response:
        return web.Response(text=shell, content_type="text/html")

    app = web.Application()
    app.router.add_get("/", _shell)
    app.router.add_get("/assets/app.js", _app_js)
    app.router.add_get("/api/v1/items", _api_items)
    base, runner = await _serve(app)
    try:
        ctx = await make_ctx(
            base,
            calibrate=False,
            js_render=True,
            js_render_pages=1,
            js_render_timeout=15.0,
            js_render_wait=0.1,
        )
        report = await render_into_crawl(ctx, CrawlResult(base_url=base))
        blocked = report.blocked_requests()
        assert any("localhost:9" in request.url for request in blocked)
        assert all(request.url.startswith(base) for request in report.all_requests())
    finally:
        await runner.cleanup()


# -------------------------------------------------------------------------
# CLI wiring
# -------------------------------------------------------------------------


def test_cli_exposes_the_javascript_flags():
    from typer.testing import CliRunner

    from zerospecter.cli import app

    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "--js-render" in result.stdout
    assert "--js-render-pages" in result.stdout


def test_cli_js_render_flag_lands_in_options():
    from zerospecter.config import default_settings
    from zerospecter.runner import build_options

    options = build_options(
        default_settings(),
        js_render=True,
        js_render_pages=2,
        js_render_timeout=9.0,
    )
    assert options.js_render is True
    assert options.js_render_pages == 2
    assert options.js_render_timeout == 9.0


@needs_browser
async def test_engine_scan_with_rendering_completes(spa_server, tmp_path):
    """One full module run with rendering on: findings, notes and a written report."""
    from rich.console import Console

    from zerospecter.runner import execute_scan

    options = ScanOptions(
        lab_mode=True,
        rate=500.0,
        threads=4,
        timeout=5.0,
        retries=1,
        depth=0,
        ports="80",
        wordlist_tier="small",
        max_requests=2000,
        js_render=True,
        js_render_pages=1,
        js_render_timeout=20.0,
        js_render_wait=0.2,
        checks=["secret-in-response"],
        formats=["json"],
        output_dir=str(tmp_path),
    )
    result = await execute_scan(
        Console(file=io.StringIO()),
        spa_server["base"],
        options,
        modules=["vuln"],
        show_dashboard=False,
    )
    assert result.report is not None
    assert result.error is None
    assert any("JavaScript rendering" in note for note in result.report.notes)
    assert "json" in result.paths


@pytest.mark.asyncio
async def test_render_unavailable_message_is_actionable(monkeypatch):
    renderer = BrowserRenderer.__new__(BrowserRenderer)
    renderer.scope = None
    renderer.options = RenderOptions()
    renderer.state = None
    renderer.bus = None
    renderer.cancel = None
    renderer.limiter = None
    renderer._playwright = None
    renderer._playwright_manager = None
    renderer._browser = None
    renderer._context = None
    renderer._blocked = []
    renderer._seen = 0

    monkeypatch.setitem(__import__("sys").modules, "playwright.async_api", None)
    with pytest.raises(RenderUnavailable) as excinfo:
        await renderer.start()
    assert "pip install" in str(excinfo.value)


def test_no_third_party_requests_by_default():
    assert RenderOptions().allow_third_party is False
    assert "image" in RenderOptions().blocked_resource_types


# -------------------------------------------------------------------------
# click-driven exploration
# -------------------------------------------------------------------------

CLICK_SHELL = """<!doctype html>
<html><head><title>Fixture clicks</title></head>
<body>
  <div id="view">home</div>
  <button id="tab" onclick="loadTab()">Reports tab</button>
  <button id="danger">Delete account</button>
  <form action="/api/delete" method="post">
    <input name="id"><button type="submit">Submit</button>
  </form>
  <a href="/elsewhere">Elsewhere</a>
  <script>
    async function loadTab() {
      const response = await fetch('/api/v2/tab?panel=reports');
      const data = await response.json();
      document.getElementById('view').innerHTML =
        '<a href="/reports/2024?format=pdf">Download</a><p>' + data.rows + '</p>';
    }
  </script>
</body></html>
"""


async def _click_shell(request: web.Request) -> web.Response:
    return web.Response(text=CLICK_SHELL, content_type="text/html")


async def _click_tab(request: web.Request) -> web.Response:
    return web.json_response({"rows": 3})


async def _elsewhere(request: web.Request) -> web.Response:
    return web.Response(text="<html><body>elsewhere</body></html>", content_type="text/html")


async def _delete(request: web.Request) -> web.Response:
    return web.json_response({"deleted": True})


def build_click_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", _click_shell)
    app.router.add_get("/api/v2/tab", _click_tab)
    app.router.add_get("/elsewhere", _elsewhere)
    app.router.add_post("/api/delete", _delete)
    return app


@pytest.fixture
async def click_server():
    base, runner = await _serve(build_click_app())
    yield {"base": base}
    await runner.cleanup()


def _explore_options(**overrides):
    defaults = {
        "js_render": True,
        "js_explore": True,
        "js_explore_clicks": 3,
        "js_render_pages": 1,
        "js_render_timeout": 20.0,
        "js_render_wait": 0.2,
    }
    defaults.update(overrides)
    return defaults


@needs_browser
async def test_explore_clicks_a_tab_and_records_what_it_loaded(make_ctx, click_server):
    ctx = await make_ctx(click_server["base"], calibrate=False, **_explore_options())
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    report = ctx.render_report

    clicked = [action for action in report.clicks if action.dom]
    assert clicked, "the tab should have been clicked"
    tab = next(action for action in clicked if "Reports" in action.label)
    assert 'href="/reports/2024?format=pdf"' in tab.dom
    assert any("panel=reports" in request.url for request in tab.requests)

    # What the click revealed joins the crawl surface.
    assert any("format=pdf" in url for url in crawl.links)
    assert any("panel=reports" in url for url in crawl.rendered_requests)


@needs_browser
async def test_explore_refuses_destructive_and_form_controls(make_ctx, click_server):
    ctx = await make_ctx(click_server["base"], calibrate=False, **_explore_options(js_explore_clicks=6))
    await build_surface(ctx, max_pages=1, max_scripts=1)
    report = ctx.render_report

    skipped = {action.label: action.skipped_reason for action in report.clicks if action.skipped_reason}
    assert any("Delete" in label and "state-changing" in reason for label, reason in skipped.items())
    assert any("Submit" in label and "form" in reason for label, reason in skipped.items())
    assert any("Elsewhere" in label and "navigates" in reason for label, reason in skipped.items())
    # Nothing destructive was clicked: the POST endpoint was never reached.
    assert not any(
        "/api/delete" in request.url
        for action in report.clicks
        for request in action.requests
    )


@needs_browser
async def test_explore_respects_the_click_cap(make_ctx, click_server):
    ctx = await make_ctx(click_server["base"], calibrate=False, **_explore_options(js_explore_clicks=1))
    await build_surface(ctx, max_pages=1, max_scripts=1)
    clicked = [action for action in ctx.render_report.clicks if action.dom]
    assert len(clicked) == 1


# -------------------------------------------------------------------------
# post-render probing: DOM XSS that only exists after JavaScript runs
# -------------------------------------------------------------------------

XSS_SHELL = """<!doctype html>
<html><body>
  <div id="out">loading</div>
  <script>
    const hash = decodeURIComponent(location.hash.slice(1));
    const query = new URLSearchParams(location.search).get('q') || '';
    document.getElementById('out').innerHTML = hash + query;
  </script>
</body></html>
"""

SAFE_SHELL = """<!doctype html>
<html><body>
  <div id="out">loading</div>
  <script>
    const hash = decodeURIComponent(location.hash.slice(1));
    const query = new URLSearchParams(location.search).get('q') || '';
    document.getElementById('out').textContent = hash + query;
  </script>
</body></html>
"""


def build_xss_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/", lambda request: web.Response(text=XSS_SHELL, content_type="text/html"))
    app.router.add_get(
        "/safe", lambda request: web.Response(text=SAFE_SHELL, content_type="text/html")
    )
    return app


@pytest.fixture
async def xss_server():
    base, runner = await _serve(build_xss_app())
    yield {"base": base}
    await runner.cleanup()


def _probe_options(**overrides):
    defaults = {
        "js_render": True,
        "js_probe": True,
        "js_probe_targets": 2,
        "js_render_pages": 1,
        "js_render_timeout": 20.0,
        "js_render_wait": 0.2,
    }
    defaults.update(overrides)
    return defaults


async def _run_dom_check(ctx, crawl, target_url: str, targets: int = 2):
    from zerospecter.checks import CheckContext, build_checks
    from zerospecter.recon.crawl import Parameter, dedupe_parameters, extract_query_params
    from zerospecter.recon.surface import open_dom_prober

    prober = await open_dom_prober(ctx)
    assert prober is not None
    try:
        params = list(extract_query_params(target_url))
        params.append(Parameter(name="q", value="", source="query", url=target_url))
        check_ctx = CheckContext(
            http=ctx.http,
            base_url=target_url,
            state=ctx.state,
            crawl=crawl,
            params=dedupe_parameters(params),
            soft404=ctx.soft404,
            cancel=ctx.cancel,
            dom_probe=prober,
            extra={"js_probe_targets": targets},
        )
        return await build_checks(check_ctx, names=["dom-xss-execution"])[0].run()
    finally:
        await prober.close()


@needs_browser
async def test_dom_xss_execution_check_reports_execution(make_ctx, xss_server):
    from zerospecter.core.models import Severity

    ctx = await make_ctx(xss_server["base"], calibrate=False, **_probe_options())
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    findings = await _run_dom_check(ctx, crawl, ctx.base_url)

    assert findings, "the payload executes on this page, the check must say so"
    assert any(
        finding.severity == Severity.HIGH and "executes" in finding.title for finding in findings
    )


@needs_browser
async def test_dom_xss_execution_check_stays_quiet_on_a_safe_page(make_ctx, xss_server):
    from zerospecter.core.models import Severity

    ctx = await make_ctx(xss_server["base"], calibrate=False, **_probe_options())
    crawl = await build_surface(ctx, max_pages=1, max_scripts=1)
    findings = await _run_dom_check(ctx, crawl, ctx.base_url.rstrip("/") + "/safe")

    assert not any(finding.severity == Severity.HIGH for finding in findings)


async def test_dom_check_skips_without_a_prober(make_ctx, xss_server):
    from zerospecter.checks import CheckContext, build_checks

    ctx = await make_ctx(xss_server["base"], calibrate=False)
    check_ctx = CheckContext(http=ctx.http, base_url=ctx.base_url, state=ctx.state, cancel=ctx.cancel)
    findings = await build_checks(check_ctx, names=["dom-xss-execution"])[0].run()
    assert findings == []
    assert any("requires --js-probe" in note for note in ctx.state.notes)


@needs_browser
async def test_probe_execution_observes_an_executed_payload(make_ctx, xss_server):
    from zerospecter.recon.render import BrowserRenderer, RenderOptions

    ctx = await make_ctx(xss_server["base"], calibrate=False)
    renderer = BrowserRenderer(
        ctx.scope, RenderOptions(settle=0.2, timeout=15.0), state=ctx.state, cancel=ctx.cancel
    )
    marker = "zsprobe123"
    payload = f'"><img src=x id=zs-{marker} onerror="window.__zs_probe=\'{marker}\'">'
    try:
        outcome = await renderer.probe_execution(f"{ctx.base_url}#{payload}", marker)
        assert outcome.executed is True
        assert outcome.injected is True
        safe = await renderer.probe_execution(
            f"{ctx.base_url.rstrip('/')}/safe#{payload}", marker
        )
        assert safe.executed is False
    finally:
        await renderer.close()
