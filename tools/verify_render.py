"""Prove the browser capabilities on local fixtures, with no target of your own.

Starts ``examples/spa-fixture`` in-process and demonstrates, in order:

1. rendering - the surface a plain HTTP crawl cannot see;
2. click exploration - a tab whose panel only exists after a click;
3. post-render probing - a payload that the page's own script executes;
4. authenticated scanning - the same endpoint, refused and then allowed.

    python3 tools/verify_render.py          (or: bash start --verify-render)

Exits non-zero when any capability fails, so it doubles as a smoke test. Only
loopback is contacted; nothing third-party is scanned, clicked or submitted.
Needs Playwright and Chromium: ``pip install 'zerospecter[js]' && playwright install chromium``.
"""

from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from zerospecter.core.auth import AuthProfile  # noqa: E402
from zerospecter.core.login import LoginConfig, http_login  # noqa: E402
from zerospecter.recon.crawl import FormInfo  # noqa: E402
from zerospecter.recon.forms import plan_submissions, submit_forms  # noqa: E402
from zerospecter.core.runtime import (
    ScanOptions,  # noqa: E402
    create_context,  # noqa: E402
)
from zerospecter.recon.crawl import dedupe_parameters, extract_query_params  # noqa: E402
from zerospecter.recon.render import BrowserRenderer, RenderOptions, playwright_installed  # noqa: E402
from zerospecter.recon.surface import build_surface  # noqa: E402

sys.path.insert(0, str(ROOT / "examples" / "spa-fixture"))
from app import serve  # noqa: E402


def surface_rows(crawl) -> dict[str, int | str]:
    params = list(extract_query_params(crawl.base_url))
    for link in crawl.links:
        params.extend(extract_query_params(link))
    for url in crawl.rendered_requests:
        params.extend(extract_query_params(url))
    unique = dedupe_parameters(params)
    return {
        "pages": len(crawl.pages),
        "links": len(crawl.links),
        "forms": len(crawl.forms),
        "form fields": sum(len(form.fields) for form in crawl.forms),
        "parameters": len(unique),
        "js endpoints": len(crawl.js_endpoints),
        "api calls seen": len(crawl.rendered_requests),
        "rendered DOM": len(crawl.rendered_html),
    }


async def scan(base: str, **overrides):
    params: dict[str, object] = {
        "lab_mode": True,
        "rate": 500.0,
        "timeout": 5.0,
        "retries": 1,
        "js_render": True,
        "js_render_pages": 2,
        "js_render_timeout": 20.0,
        "js_render_wait": 0.3,
    }
    params.update(overrides)
    options = ScanOptions(**params)  # type: ignore[arg-type]
    ctx = await create_context(base, options)
    try:
        await ctx.calibrate_soft404()
        crawl = await build_surface(ctx, max_pages=2, max_scripts=2)
        return ctx, crawl
    finally:
        await ctx.http.close()


async def check_auth(base: str) -> tuple[int, int]:
    """Same private endpoint, without and with a session."""
    results = []
    for profile in (None, AuthProfile(cookies={"session": "fixture"}, source="verify")):
        options = ScanOptions(lab_mode=True, rate=500.0, timeout=5.0, retries=0)
        options.auth = profile
        ctx = await create_context(base, options)
        try:
            result = await ctx.http.get(f"{base}/private")
            results.append(result.status or 0)
        finally:
            await ctx.http.close()
    return results[0], results[1]


async def main() -> int:
    if not playwright_installed():
        print("Playwright is not installed: pip install 'zerospecter[js]' && playwright install chromium")
        return 2

    base, runner = await serve(port=0)
    checks: list[tuple[str, bool, str]] = []
    try:
        plain_ctx, plain = await scan(base, js_render=False)
        render_ctx, rendered = await scan(base, js_render=True)
        await plain_ctx.http.close()
        await render_ctx.http.close()
        plain_rows = surface_rows(plain)
        rendered_rows = surface_rows(rendered)

        print(f"fixture: {base}\n")
        print(f"{'surface':16} {'plain HTTP':>12} {'--js-render':>12}  {'gain':>6}")
        print("-" * 52)
        for key in plain_rows:
            gain = int(rendered_rows[key]) - int(plain_rows[key])
            print(f"{key:16} {plain_rows[key]:>12} {rendered_rows[key]:>12}  {gain:>+6}")
        print("-" * 52)
        surface_ok = int(rendered_rows["links"]) > int(plain_rows["links"])
        gained = int(rendered_rows["links"]) - int(plain_rows["links"])
        checks.append(("rendering", surface_ok, f"{gained:+d} link(s) on the rendered crawl"))

        # ---- clicks
        click_ctx, click_crawl = await scan(base, js_explore=True, js_explore_clicks=3)
        await click_ctx.http.close()
        report = click_ctx.render_report
        clicked = [action for action in report.clicks if action.dom]
        click_endpoints = {
            request.url
            for action in clicked
            for request in action.requests
            if request.is_api
        }
        click_ok = bool(clicked) and any("panel=audit" in url for url in click_endpoints)
        audit_link = any("audit/2026" in url for url in click_crawl.links)
        checks.append(
            (
                "clicks",
                click_ok and audit_link,
                f"{len(clicked)} control(s) clicked, {len(click_endpoints)} endpoint(s), "
                f"{'audit link found' if audit_link else 'no audit link'}",
            )
        )

        # ---- post-render probe
        marker = "verify123"
        payload = f'"><img src=x id=zs-{marker} onerror="window.__zs_probe=\'{marker}\'">'
        probe_ctx = await create_context(
            base, ScanOptions(lab_mode=True, rate=500.0, timeout=15.0, retries=0, js_render=True)
        )
        renderer = BrowserRenderer(
            probe_ctx.scope,
            RenderOptions(settle=0.3, timeout=15.0),
            state=probe_ctx.state,
            cancel=probe_ctx.cancel,
        )
        try:
            vulnerable = await renderer.probe_execution(f"{base}/dom#{payload}", marker)
            safe = await renderer.probe_execution(f"{base}/dashboard#{payload}", marker)
        finally:
            await renderer.close()
            await probe_ctx.http.close()
        checks.append(
            (
                "dom probe",
                vulnerable.executed and not safe.executed,
                f"vulnerable page executed={vulnerable.executed}, "
                f"safe page executed={safe.executed}",
            )
        )


        # ---- automated login
        login_ctx = await create_context(
            base, ScanOptions(lab_mode=True, rate=500.0, timeout=15.0, retries=0)
        )
        try:
            outcome = await http_login(
                login_ctx.http,
                LoginConfig(
                    url=f"{base}/login",
                    username="demo",
                    password="demo-pass",
                    mode="form",
                    success_url_contains="/app",
                ),
                base,
            )
            protected = await login_ctx.http.get(f"{base}/app")
        finally:
            await login_ctx.http.close()
        checks.append(
            (
                "login",
                outcome.ok and protected.status == 200,
                f"{outcome.describe()}, /app -> {protected.status}",
            )
        )

        # ---- canary form submission (destructive form refused)
        form_ctx = await create_context(
            base, ScanOptions(lab_mode=True, rate=500.0, timeout=15.0, retries=0)
        )
        try:
            targets = plan_submissions(
                [
                    FormInfo(action="/form-echo", method="POST", fields=["q"]),
                    FormInfo(action="/account/delete", method="POST", fields=["q"]),
                ],
                base,
                limit=2,
            )
            results = await submit_forms(form_ctx.http, targets, delay=0)
        finally:
            await form_ctx.http.close()
        sent = [item for item in results if item.sent]
        refused = [item for item in results if item.refused]
        checks.append(
            (
                "forms",
                len(sent) == 1 and len(refused) == 1 and sent[0].status == 200,
                f"{len(sent)} canary submission(s) accepted, {len(refused)} destructive form refused",
            )
        )

        # ---- typed-input DOM XSS + click chains
        chain_ctx = await create_context(
            base, ScanOptions(lab_mode=True, rate=500.0, timeout=15.0, retries=0)
        )
        renderer = BrowserRenderer(
            chain_ctx.scope,
            RenderOptions(
                settle=0.3, timeout=15.0, explore=True, explore_clicks=3, explore_depth=2
            ),
            state=chain_ctx.state,
            cancel=chain_ctx.cancel,
        )
        try:
            typed_bad = await renderer.probe_typed(f"{base}/form-echo", "typed1", allow_submit=True)
            typed_safe = await renderer.probe_typed(f"{base}/form-safe", "typed2", allow_submit=True)
            chains = await renderer.explore(f"{base}/chain")
        finally:
            await renderer.close()
            await chain_ctx.http.close()
        checks.append(
            (
                "typed XSS",
                typed_bad.executed and not typed_safe.executed,
                f"unsafe page executed={typed_bad.executed} (submitted={typed_bad.submitted}), "
                f"safe page executed={typed_safe.executed}",
            )
        )
        deep = [action for action in chains if action.depth == 2 and action.dom]
        details = any(
            "/api/v2/details" in request.url for action in deep for request in action.requests
        )
        checks.append(
            (
                "click chains",
                bool(deep) and details,
                f"{len(deep)} depth-2 chain(s), details endpoint "
                f"{'reached' if details else 'not reached'}",
            )
        )

        # ---- authenticated scanning
        unauthorised, authorised = await check_auth(base)
        checks.append(
            (
                "session",
                unauthorised == 401 and authorised == 200,
                f"/private without session -> {unauthorised}, with session -> {authorised}",
            )
        )
    finally:
        await runner.cleanup()

    print(f"\n{'capability':14} {'result':7} detail")
    print("-" * 78)
    for name, ok, detail in checks:
        print(f"{name:14} {'OK' if ok else 'FAIL':7} {detail}")
    print("-" * 78)
    failed = [name for name, ok, _ in checks if not ok]
    if failed:
        print("FAILED: " + ", ".join(failed))
        return 1
    print("All browser capabilities verified on the local fixture.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
