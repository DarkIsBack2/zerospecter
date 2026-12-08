"""The crawl surface: HTTP crawl, plus an optional JavaScript rendering pass.

Everything a scan knows about the application's shape comes from one
:class:`~zerospecter.recon.crawl.CrawlResult`: pages, links, forms, parameters,
JavaScript endpoints. This module builds that object once, in one place, so the
modules that need a surface cannot disagree about what it contains.

With ``--js-render`` the HTTP crawl is followed by a headless Chromium pass over
the pages the crawl found. The rendered DOM is then merged back in:

* links, forms, scripts, HTML comments and JS endpoints found **only after**
  JavaScript ran are added to the crawl;
* every same-origin request the page made (XHR/fetch/documents) becomes a
  candidate endpoint, and its query string becomes candidate parameters, so the
  parameter and probe stages test the API the application actually talks to;
* the post-render DOM is kept in :attr:`CrawlResult.rendered_html` for the checks
  that scan page content (secrets, DOM sinks, WebSocket endpoints);
* script bundles referenced by the rendered DOM are fetched through the normal
  HTTP client, so they stay rate-limited and scope-checked.

Rendered links go to the front of :attr:`CrawlResult.links`: they are the part
of the surface the server never showed, and the modules that slice the first
N links would otherwise drop them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

from ..core.events import EventType
from ..core.models import Observation, Severity
from .crawl import (
    SKIP_EXTENSIONS,
    Crawler,
    CrawlResult,
    extract_comments,
    extract_forms,
    extract_js_endpoints,
    extract_links,
    extract_query_params,
    extract_scripts,
    normalise_url,
)
from .render import (
    ENDPOINT_RESOURCE_TYPES,
    BrowserRenderer,
    RenderOptions,
    RenderReport,
    RenderUnavailable,
    playwright_installed,
)

logger = logging.getLogger("zerospecter.surface")

#: How many links the rendering pass may contribute (keeps the surface bounded).
MAX_RENDERED_LINKS = 200
#: How many rendered-only script bundles to fetch for static analysis.
MAX_RENDERED_SCRIPTS = 6
#: Hard cap on the JS endpoint list carried into the probe stages.
MAX_JS_ENDPOINTS = 100


@dataclass
class SurfaceMerge:
    """What the rendering pass actually added to the crawl surface."""

    pages: int = 0
    links: int = 0
    forms: int = 0
    scripts: int = 0
    comments: int = 0
    endpoints: int = 0
    params: int = 0
    clicks: int = 0

    def describe(self) -> str:
        clicks = f", {self.clicks} click view(s)" if self.clicks else ""
        return (
            f"{self.pages} rendered page(s){clicks} added {self.links} link(s), "
            f"{self.forms} form(s), {self.scripts} script(s), "
            f"{self.endpoints} endpoint(s) and {self.params} parameter(s)"
        )


def _clean_url(url: str) -> str:
    """Drop the fragment and any credentials from a captured request URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def merge_rendered(crawl: CrawlResult, report: RenderReport) -> SurfaceMerge:
    """Fold a :class:`RenderReport` into ``crawl`` in place."""
    stats = SurfaceMerge()
    base = crawl.base_url or (report.pages[0].url if report.pages else "")
    base_origin = _origin_of(base)
    new_links: list[str] = []

    def absorb_html(page_url: str, html: str) -> None:
        for link in extract_links(html):
            normalised = normalise_url(page_url, link, base_origin)
            if normalised:
                new_links.append(normalised)
        for script in extract_scripts(html):
            normalised = normalise_url(page_url, script, base_origin)
            if normalised and normalised not in crawl.scripts:
                crawl.scripts.append(normalised)
                stats.scripts += 1
        for form in extract_forms(html):
            if form not in crawl.forms:
                crawl.forms.append(form)
                stats.forms += 1
        for comment in extract_comments(html):
            if comment not in crawl.comments:
                crawl.comments.append(comment)
                stats.comments += 1
        for endpoint in extract_js_endpoints(html):
            absolute = urljoin(page_url, endpoint)
            if absolute not in crawl.js_endpoints:
                crawl.js_endpoints.append(absolute)

    def absorb_requests(requests: list) -> None:
        for request in requests:
            if request.blocked or request.resource_type not in ENDPOINT_RESOURCE_TYPES:
                continue
            url = _clean_url(request.url)
            if not url or not _in_origin(url, base_origin):
                continue
            if urlsplit(url).path.lower().endswith(SKIP_EXTENSIONS):
                continue
            if url not in crawl.rendered_requests:
                crawl.rendered_requests.append(url)
            if request.is_api:
                stats.endpoints += 1
            new_links.append(url)

    for page in report.pages:
        if not page.html:
            continue
        page_url = page.final_url or page.url
        crawl.rendered_html[page_url] = page.html
        stats.pages += 1
        if page_url not in crawl.pages:
            crawl.pages.append(page_url)
        absorb_html(page_url, page.html)

    # What the clicks revealed: a tab that renders a panel, a menu that loads a
    # module, a hash route that swaps the view. Same treatment as a rendered page.
    for index, click in enumerate(report.clicks):
        if not click.dom:
            continue
        label = click.page_url
        key = f"{label}#click-{index + 1}"
        crawl.rendered_html[key] = click.dom
        stats.clicks += 1
        absorb_html(label, click.dom)
        absorb_requests(click.requests)

    absorb_requests(report.all_requests())

    # Rendered links first: they are the surface the server never served.
    ordered = list(dict.fromkeys(new_links))
    rendered_only = [url for url in ordered if url not in crawl.links][:MAX_RENDERED_LINKS]
    crawl.links = rendered_only + crawl.links
    stats.links = len(rendered_only)

    known = {param.name for param in extract_query_params(crawl.base_url or base)}
    for url in [*crawl.links, *crawl.rendered_requests]:
        for param in extract_query_params(url):
            if param.name not in known:
                known.add(param.name)
                stats.params += 1

    crawl.js_endpoints = list(dict.fromkeys(crawl.js_endpoints))[:MAX_JS_ENDPOINTS]
    crawl.rendered_requests = list(dict.fromkeys(crawl.rendered_requests))
    return stats


def _origin_of(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    return urlunsplit((parts.scheme, parts.netloc, "", "", "")).rstrip("/")


def _in_origin(url: str, base_origin: str) -> bool:
    return bool(base_origin) and _origin_of(url) == base_origin


async def build_surface(
    ctx,
    *,
    max_pages: int = 5,
    max_scripts: int = 5,
    render: bool | None = None,
) -> CrawlResult:
    """Crawl the target and, when enabled, render it. One surface for every module."""
    crawl = await Crawler(
        ctx.http, ctx.base_url, max_pages=max_pages, max_scripts=max_scripts, cancel=ctx.cancel
    ).crawl()
    enabled = getattr(ctx.options, "js_render", False) if render is None else render
    if enabled:
        await render_into_crawl(ctx, crawl)
    return crawl


async def render_into_crawl(
    ctx,
    crawl: CrawlResult,
    urls: list[str] | None = None,
) -> RenderReport:
    """Render the crawl's pages and merge the result into ``crawl``.

    Never raises: a missing browser, a crashed page or a timeout becomes a note
    and the scan continues with the plain-HTTP surface.
    """
    options = RenderOptions.from_scan_options(ctx.options)
    targets = urls or [ctx.base_url, *[page for page in crawl.pages if page != ctx.base_url]]
    targets = list(dict.fromkeys(targets))[: options.max_pages]

    ctx.state.set_stage("render")
    ctx.add_total(len(targets))
    await ctx.emit(
        EventType.STAGE,
        f"JavaScript rendering: {len(targets)} page(s) in headless Chromium",
        {"pages": len(targets)},
    )

    if not playwright_installed():
        report = RenderReport(
            error="Playwright is not installed; run: pip install 'zerospecter[js]'"
        )
        _account_progress(ctx, targets, report)
        return _record_unavailable(ctx, report)

    renderer = BrowserRenderer(
        ctx.scope,
        options,
        state=ctx.state,
        bus=ctx.bus,
        cancel=ctx.cancel,
        limiter=ctx.http.limiter,
    )
    report = RenderReport()
    try:
        report = await renderer.render_many(targets)
    except RenderUnavailable as exc:
        report.error = str(exc)
    except Exception as exc:  # noqa: BLE001 - rendering is an enhancement, never a dependency
        logger.debug("rendering pass failed", exc_info=True)
        report.error = f"{type(exc).__name__}: {exc}"
    finally:
        await renderer.close()

    _account_progress(ctx, targets, report)

    if report.error and not report.rendered:
        return _record_unavailable(ctx, report)

    ctx.render_report = report
    stats = merge_rendered(crawl, report)
    if stats.scripts:
        await _fetch_rendered_scripts(ctx, crawl)

    summary = report.describe()
    ctx.note(f"JavaScript rendering: {summary}; {stats.describe()}")
    await ctx.emit(
        EventType.INFO,
        f"JavaScript rendering: {summary}",
        {"rendered": len(report.rendered), "blocked": len(report.blocked_requests())},
    )
    ctx.add_observation(
        Observation(
            kind="render",
            target=ctx.base_url,
            label="javascript rendering",
            status="done" if report.rendered else "empty",
            detail=f"{summary}; {stats.describe()}",
            severity=Severity.INFO,
            metadata={
                "module": "render",
                "pages": [page.url for page in report.rendered],
                "clicks": [click.label for click in report.clicks if click.dom][:20],
                "api_endpoints": report.api_endpoints()[:50],
                "blocked": [request.url for request in report.blocked_requests()][:50],
            },
        )
    )
    return report


def _account_progress(ctx, targets: list[str], report: RenderReport) -> None:
    """Keep the dashboard's task counter honest even when rendering fails."""
    done = len(report.pages)
    for _ in range(done):
        ctx.progress()
    for _ in range(max(0, len(targets) - done)):
        ctx.progress(failed=True)


def _record_unavailable(ctx, report: RenderReport) -> RenderReport:
    message = report.error or "JavaScript rendering is unavailable"
    ctx.note(f"JavaScript rendering skipped: {message}")
    return report


async def open_dom_prober(ctx):
    """Open a browser session for post-render probing, or explain why not.

    Returns a started :class:`~zerospecter.recon.render.BrowserRenderer` the
    checks can call ``probe_execution`` on, or ``None`` with a note recorded.
    The caller owns the session and must close it.
    """
    if not playwright_installed():
        ctx.note(
            "dom-xss-execution skipped: Playwright is not installed "
            "(pip install 'zerospecter[js]' && playwright install chromium)"
        )
        return None
    renderer = BrowserRenderer(
        ctx.scope,
        RenderOptions.from_scan_options(ctx.options),
        state=ctx.state,
        bus=ctx.bus,
        cancel=ctx.cancel,
        limiter=ctx.http.limiter,
    )
    try:
        await renderer.start()
    except RenderUnavailable as exc:
        ctx.note(f"dom-xss-execution skipped: {exc}")
        await renderer.close()
        return None
    return renderer


async def _fetch_rendered_scripts(ctx, crawl: CrawlResult, limit: int = MAX_RENDERED_SCRIPTS) -> None:
    """Fetch bundles that only the rendered DOM referenced (scope-checked, limited)."""
    added = 0
    for url in list(crawl.scripts):
        if added >= limit:
            break
        if url in crawl.script_bodies:
            continue
        try:
            result = await ctx.http.get(url)
        except Exception:  # noqa: BLE001
            continue
        if result.error or not result.status or result.status >= 400 or not result.body:
            continue
        crawl.script_bodies[url] = result.body
        crawl.js_endpoints.extend(extract_js_endpoints(result.body))
        added += 1
    if added:
        crawl.js_endpoints = list(dict.fromkeys(crawl.js_endpoints))[:MAX_JS_ENDPOINTS]
