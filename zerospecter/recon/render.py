"""JavaScript rendering: headless Chromium through Playwright (opt-in).

Modern applications ship an almost empty HTML shell and build the page in the
browser. A crawler that only parses the server's HTML therefore finds no links,
no forms and no API endpoints on exactly the sites where the interesting surface
lives. This module adds a second pass: it opens the pages the crawler already
found in headless Chromium, waits for the network to settle, keeps the rendered
DOM and every request the page made, and hands both back to the crawler.

Design constraints
------------------
* **Opt-in.** Nothing here runs unless ``--js-render`` is passed; the default
  behaviour of the scanner is byte-for-byte unchanged.
* **Scope first.** Every request the browser makes is checked against the same
  :class:`~zerospecter.core.scope.Scope` as the HTTP client *before* it is sent.
  Out-of-scope hosts and private/link-local addresses are aborted and recorded,
  and the cloud metadata addresses stay blocked even in lab mode.
* **Passive by default.** The renderer navigates and observes. Clicking, typing
  and form submission are separate opt-in flags (``--js-explore``,
  ``--js-probe-typed``, ``--submit-forms``), each bounded and each refused for
  anything that looks destructive.
* **Bounded.** Page count, per-page timeout, settle time, page request budget and
  captured HTML size are all capped, and cancellation is honoured between pages.
* **Optional dependency.** Playwright is imported lazily. Without it the scanner
  reports that rendering is unavailable and continues with plain HTTP.

The rendered DOM and the observed request list are merged into the crawl surface
by :mod:`zerospecter.recon.surface`; this module knows nothing about checks.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..core.auth import AuthProfile
from ..core.platform import browser_help, chromium_path
from ..core.login import LoginConfig, LoginOutcome
from ..core.scope import Scope, ScopeDecision
from .forms import DESTRUCTIVE_PATH

LOGGER = logging.getLogger("zerospecter.render")

#: Resource types fetched by the browser that never change the DOM surface.
STATIC_RESOURCE_TYPES = ("image", "media", "font")

#: Request types kept as candidate endpoints when they belong to the target.
ENDPOINT_RESOURCE_TYPES = (
    "document",
    "xhr",
    "fetch",
    "script",
    "eventsource",
    "websocket",
    "other",
)

MAX_HTML_BYTES = 2_000_000

#: Elements that are worth clicking when exploring a rendered page.
CLICKABLE_SELECTOR = (
    "button, [role=button], [role=tab], [role=menuitem], [role=switch], summary, "
    "input[type=button], a[href], [onclick], [data-toggle]"
)

#: Labels that suggest a state-changing action. Never clicked, whatever the tag.
DESTRUCTIVE_TEXT = re.compile(
    r"delete|remove|destroy|erase|drop|truncate|logout|log\s*out|sign\s*out|signout|unsubscribe|"
    r"buy|pay|purchase|checkout|order|book|reserve|send|submit|save|store|upload|publish|post|"
    r"confirm|accept|approve|invite|reset|revoke|disable|deactivate|suspend|withdraw|transfer|"
    r"cancel|archive|trash|merge|close\s*account|unlink",
    re.IGNORECASE,
)

_CLICK_CANDIDATES_JS = """
(selector) => {
  const nodes = Array.from(document.querySelectorAll(selector));
  return nodes.map((el, index) => {
    const text = (el.innerText || el.value || el.getAttribute('aria-label')
      || el.getAttribute('title') || el.textContent || '').trim().slice(0, 80);
    return {
      index,
      tag: el.tagName.toLowerCase(),
      type: (el.getAttribute('type') || '').toLowerCase(),
      role: (el.getAttribute('role') || '').toLowerCase(),
      href: el.getAttribute('href') || '',
      text,
      inForm: !!el.closest('form'),
      visible: !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length),
      disabled: !!(el.disabled || el.getAttribute('aria-disabled') === 'true'),
    };
  });
}
"""

_CLICK_ELEMENT_JS = """
({selector, index}) => {
  const nodes = Array.from(document.querySelectorAll(selector));
  return nodes[index] || null;
}
"""


class RenderUnavailable(RuntimeError):
    """Raised when the rendering backend cannot be used on this machine."""


def playwright_installed() -> bool:
    """True when the optional ``playwright`` package can be imported."""
    try:
        import playwright.async_api  # noqa: F401
    except Exception:  # noqa: BLE001 - any import failure means "not usable"
        return False
    return True


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


@dataclass(slots=True)
class RenderOptions:
    """Everything the renderer is allowed to spend, in one place."""

    max_pages: int = 5
    timeout: float = 25.0
    idle_timeout: float = 8.0
    settle: float = 1.0
    request_budget: int = 400
    viewport_width: int = 1366
    viewport_height: int = 900
    allow_third_party: bool = False
    verify_tls: bool = True
    user_agent: str = ""
    headless: bool = True
    blocked_resource_types: tuple[str, ...] = STATIC_RESOURCE_TYPES
    max_html_bytes: int = MAX_HTML_BYTES
    # Click-driven exploration of the rendered page (see BrowserRenderer.explore).
    explore: bool = False
    explore_clicks: int = 5
    explore_depth: int = 1
    # Typed-input DOM probe (see BrowserRenderer.probe_typed).
    typed_probe: bool = False
    allow_submit: bool = False
    # Session applied to the browser context (same profile as the HTTP client).
    auth: AuthProfile | None = None
    # Login to perform in the browser when the login page is built by JavaScript.
    login: LoginConfig | None = None

    def __post_init__(self) -> None:
        self.max_pages = int(_clamp(int(self.max_pages), 1, 25))
        self.timeout = _clamp(float(self.timeout), 1.0, 180.0)
        self.idle_timeout = _clamp(float(self.idle_timeout), 0.0, self.timeout)
        self.settle = _clamp(float(self.settle), 0.0, 30.0)
        self.request_budget = int(_clamp(int(self.request_budget), 10, 5_000))
        self.viewport_width = int(_clamp(int(self.viewport_width), 320, 3_840))
        self.viewport_height = int(_clamp(int(self.viewport_height), 240, 2_160))
        self.max_html_bytes = int(_clamp(int(self.max_html_bytes), 1_024, 20_000_000))
        self.explore_clicks = int(_clamp(int(self.explore_clicks), 1, 20))
        self.explore_depth = int(_clamp(int(self.explore_depth), 1, 3))

    @classmethod
    def from_scan_options(cls, options: Any) -> RenderOptions:
        """Build render options from :class:`~zerospecter.core.runtime.ScanOptions`."""
        return cls(
            max_pages=getattr(options, "js_render_pages", 5),
            timeout=getattr(options, "js_render_timeout", 25.0),
            settle=getattr(options, "js_render_wait", 1.0),
            request_budget=getattr(options, "js_render_request_budget", 400),
            allow_third_party=getattr(options, "js_render_third_party", False),
            verify_tls=getattr(options, "verify_tls", True),
            user_agent=getattr(options, "user_agent", ""),
            explore=getattr(options, "js_explore", False),
            explore_clicks=getattr(options, "js_explore_clicks", 5),
            explore_depth=getattr(options, "js_explore_depth", 1),
            typed_probe=getattr(options, "js_probe_typed", False),
            allow_submit=getattr(options, "submit_forms", False),
            auth=getattr(options, "auth", None),
            login=getattr(options, "login", None),
        )


@dataclass(slots=True)
class CapturedRequest:
    """One request the rendered page made, and what the scope policy said."""

    method: str
    url: str
    resource_type: str = ""
    status: int | None = None
    blocked_reason: str = ""

    @property
    def blocked(self) -> bool:
        return bool(self.blocked_reason)

    @property
    def is_api(self) -> bool:
        return self.resource_type in ("xhr", "fetch")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "method": self.method,
            "url": self.url,
            "resource_type": self.resource_type,
        }
        if self.status is not None:
            payload["status"] = self.status
        if self.blocked_reason:
            payload["blocked"] = self.blocked_reason
        return payload


@dataclass(slots=True)
class RenderedPage:
    """The result of rendering one URL."""

    url: str
    final_url: str = ""
    status: int = 0
    html: str = ""
    title: str = ""
    requests: list[CapturedRequest] = field(default_factory=list)
    blocked: list[CapturedRequest] = field(default_factory=list)
    settled: bool = True
    truncated: bool = False
    error: str = ""
    elapsed: float = 0.0

    @property
    def ok(self) -> bool:
        return bool(self.html) and not self.error

    @property
    def api_endpoints(self) -> list[str]:
        seen: dict[str, None] = {}
        for request in self.requests:
            if request.is_api and not request.blocked:
                seen.setdefault(request.url, None)
        return list(seen)

    def describe(self) -> str:
        parts = [f"HTTP {self.status}" if self.status else "no response"]
        parts.append(f"{len(self.html)} bytes of rendered DOM")
        parts.append(f"{len(self.requests)} request(s)")
        if self.blocked:
            parts.append(f"{len(self.blocked)} blocked by scope")
        if not self.settled:
            parts.append("network never went idle")
        if self.truncated:
            parts.append("DOM truncated")
        if self.error:
            parts.append(f"error: {self.error}")
        return ", ".join(parts)


@dataclass(slots=True)
class ClickAction:
    """One bounded click and what it caused."""

    page_url: str
    label: str
    selector: str = ""
    requests: list[CapturedRequest] = field(default_factory=list)
    dom: str = ""
    error: str = ""
    skipped_reason: str = ""
    #: How many clicks deep this action went, and the labels it clicked.
    depth: int = 1
    chain: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.error and not self.skipped_reason


@dataclass(slots=True)
class DomProbeOutcome:
    """The result of loading one URL in the browser and watching the DOM."""

    url: str
    executed: bool = False
    injected: bool = False
    dialogs: list[str] = field(default_factory=list)
    marker: str = ""
    error: str = ""
    elapsed: float = 0.0
    #: Set by the typed probe: how many fields were filled, and whether a form
    #: was submitted to reach the resulting DOM.
    filled: int = 0
    typed: bool = False
    submitted: bool = False

    def describe(self) -> str:
        if self.error:
            return f"error: {self.error}"
        if self.executed:
            return "payload executed (JS ran the injected handler)"
        if self.injected:
            return "payload landed in the DOM unescaped (no execution observed)"
        return "payload inert"


@dataclass
class RenderReport:
    """Every page the renderer attempted, plus what it refused to fetch."""

    pages: list[RenderedPage] = field(default_factory=list)
    clicks: list[ClickAction] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str = ""
    elapsed: float = 0.0

    @property
    def rendered(self) -> list[RenderedPage]:
        return [page for page in self.pages if page.html]

    def all_requests(self) -> list[CapturedRequest]:
        seen: dict[tuple[str, str], CapturedRequest] = {}
        for page in self.pages:
            for request in page.requests:
                seen.setdefault((request.method, request.url), request)
        return list(seen.values())

    def blocked_requests(self) -> list[CapturedRequest]:
        return [request for page in self.pages for request in page.blocked]

    def api_endpoints(self) -> list[str]:
        seen: dict[str, None] = {}
        for page in self.pages:
            for endpoint in page.api_endpoints:
                seen.setdefault(endpoint, None)
        for click in self.clicks:
            for request in click.requests:
                if request.is_api and not request.blocked:
                    seen.setdefault(request.url, None)
        return list(seen)

    def click_requests(self) -> list[CapturedRequest]:
        return [request for click in self.clicks for request in click.requests]

    def describe(self) -> str:
        rendered = len(self.rendered)
        api = len(self.api_endpoints())
        blocked = len(self.blocked_requests())
        clicked = len([click for click in self.clicks if click.dom])
        text = (
            f"{rendered}/{len(self.pages)} page(s) rendered in {self.elapsed:.1f}s, "
            f"{api} API endpoint(s), {blocked} request(s) blocked by scope"
        )
        if self.clicks:
            text += f", {clicked} control(s) clicked"
        if self.error:
            text += f" (unavailable: {self.error})"
        return text


class BrowserRenderer:
    """Render a bounded list of URLs in one headless Chromium instance."""

    def __init__(
        self,
        scope: Scope,
        options: RenderOptions | None = None,
        *,
        state: Any = None,
        bus: Any = None,
        cancel: Any = None,
        limiter: Any = None,
    ) -> None:
        self.scope = scope
        self.options = options or RenderOptions()
        self.state = state
        self.bus = bus
        self.cancel = cancel
        self.limiter = limiter
        self._playwright: Any = None
        self._playwright_manager: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._blocked: list[CapturedRequest] = []
        self._blocked_keys: set[tuple[str, str]] = set()
        self._seen = 0

    # ------------------------------------------------------------- lifecycle
    async def __aenter__(self) -> BrowserRenderer:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self) -> None:
        """Launch Chromium. Raises :class:`RenderUnavailable` when it cannot."""
        if self._browser is not None:
            return
        try:
            from playwright.async_api import async_playwright
        except Exception as exc:  # noqa: BLE001
            raise RenderUnavailable(
                f"Playwright is not installed. {browser_help()}"
            ) from exc

        self._playwright_manager = async_playwright()
        try:
            self._playwright = await self._playwright_manager.__aenter__()
            launch_options: dict[str, Any] = {
                "headless": self.options.headless,
                "args": ["--disable-dev-shm-usage", "--disable-gpu"],
            }
            explicit = chromium_path()
            if explicit:
                # Termux ships its own Chromium; use it instead of Playwright's build.
                launch_options["executable_path"] = explicit
            self._browser = await self._playwright.chromium.launch(**launch_options)
        except Exception as exc:  # noqa: BLE001 - launch failures are all "unavailable"
            await self._stop_playwright()
            message = str(exc)
            if "Executable doesn't exist" in message or "playwright install" in message:
                raise RenderUnavailable(
                    f"the Chromium build for Playwright is missing. {browser_help()}"
                ) from exc
            raise RenderUnavailable(f"Chromium failed to start: {message.splitlines()[0]}") from exc

        context_options: dict[str, Any] = {
            "viewport": {
                "width": self.options.viewport_width,
                "height": self.options.viewport_height,
            },
            "ignore_https_errors": not self.options.verify_tls,
            "service_workers": "block",
        }
        if self.options.user_agent:
            context_options["user_agent"] = self.options.user_agent
        if self.options.auth is not None and not self.options.auth.empty:
            extra = self.options.auth.browser_headers()
            if extra:
                context_options["extra_http_headers"] = extra
        self._context = await self._browser.new_context(**context_options)
        if self.options.auth is not None and not self.options.auth.empty:
            cookies = self.options.auth.browser_cookies(self.scope.base_url)
            if cookies:
                await self._context.add_cookies(cookies)
        self._context.set_default_timeout(int(self.options.timeout * 1000))
        self._context.set_default_navigation_timeout(int(self.options.timeout * 1000))
        await self._context.route("**/*", self._route)

    async def close(self) -> None:
        for closer in (self._context, self._browser):
            if closer is not None:
                try:
                    await closer.close()
                except Exception:  # noqa: BLE001 - closing must never raise
                    LOGGER.debug("renderer: close failed", exc_info=True)
        self._context = None
        self._browser = None
        await self._stop_playwright()

    async def _stop_playwright(self) -> None:
        manager, self._playwright_manager = self._playwright_manager, None
        self._playwright = None
        if manager is not None:
            try:
                await manager.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001
                LOGGER.debug("renderer: playwright shutdown failed", exc_info=True)

    # ---------------------------------------------------------------- policy
    async def _route(self, route: Any) -> None:
        """Scope, budget and resource-type gate in front of every request."""
        request = route.request
        url = request.url
        if url.startswith(("data:", "blob:", "about:", "chrome-extension:", "javascript:")):
            await route.continue_()
            return
        if request.resource_type in self.options.blocked_resource_types:
            self._record_blocked(request, f"resource type {request.resource_type} not needed")
            await route.abort()
            return
        if self._seen >= self.options.request_budget:
            self._record_blocked(request, "page request budget reached")
            await route.abort()
            return
        if not self.options.allow_third_party:
            decision = await self._allow(url)
            if not decision.allowed:
                self._record_blocked(request, decision.reason)
                await route.abort()
                return
        self._seen += 1
        await route.continue_()

    async def _allow(self, url: str) -> ScopeDecision:
        try:
            return await self.scope.ensure_allowed(url)
        except Exception as exc:  # noqa: BLE001 - a failed check is a block, never a pass
            return ScopeDecision(False, f"scope check failed: {type(exc).__name__}: {exc}")

    def _record_blocked(self, request: Any, reason: str) -> None:
        self._blocked.append(
            CapturedRequest(
                method=request.method,
                url=request.url,
                resource_type=request.resource_type,
                blocked_reason=reason,
            )
        )
        self._blocked_keys.add((request.method, request.url))

    def _on_request_failed(self, target: Any, request: Any) -> None:
        """Record a failed request, unless we are the ones who aborted it."""
        if (request.method, request.url) in self._blocked_keys:
            return
        target.append(
            CapturedRequest(
                method=request.method,
                url=request.url,
                resource_type=request.resource_type,
            )
        )

    # --------------------------------------------------------------- render
    async def render(self, url: str) -> RenderedPage:
        """Render one URL and return its DOM plus the requests it made."""
        page_record = RenderedPage(url=url)
        started = time.perf_counter()
        self._blocked = page_record.blocked
        self._blocked_keys = set()
        self._seen = 0

        if self.cancel is not None and getattr(self.cancel, "is_cancelled", False):
            page_record.error = "cancelled"
            return page_record

        await self.start()
        assert self._context is not None

        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        if self.limiter is not None:
            await self.limiter.acquire()

        page = await self._context.new_page()
        page.on(
            "response",
            lambda response: page_record.requests.append(
                CapturedRequest(
                    method=response.request.method,
                    url=response.url,
                    resource_type=response.request.resource_type,
                    status=response.status,
                )
            ),
        )
        page.on("requestfailed", lambda request: self._on_request_failed(page_record.requests, request))
        page.on("dialog", lambda dialog: asyncio.ensure_future(_safe_close(dialog.dismiss)))
        page.on("popup", lambda popup: asyncio.ensure_future(_safe_close(popup.close)))

        html = ""
        try:
            response = await page.goto(
                url, wait_until="domcontentloaded", timeout=int(self.options.timeout * 1000)
            )
            if response is not None:
                page_record.status = response.status
            try:
                await page.wait_for_load_state(
                    "networkidle", timeout=int(self.options.idle_timeout * 1000)
                )
            except PlaywrightTimeoutError:
                page_record.settled = False
            if self.options.settle:
                await asyncio.sleep(self.options.settle)
            page_record.final_url = page.url
            html = await page.content()
            try:
                page_record.title = (await page.title())[:200]
            except PlaywrightError:
                page_record.title = ""
        except PlaywrightTimeoutError:
            page_record.error = "navigation timed out"
            page_record.settled = False
            html = await _safe_content(page)
        except PlaywrightError as exc:
            page_record.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
        except Exception as exc:  # noqa: BLE001 - one bad page never aborts the pass
            page_record.error = f"{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(Exception):
                await page.close()

        if len(html) > self.options.max_html_bytes:
            html = html[: self.options.max_html_bytes]
            page_record.truncated = True
        page_record.html = html
        page_record.elapsed = time.perf_counter() - started

        if self.state is not None:
            self.state.record_request(page_record.status or None)
            if html:
                self.state.record_bytes(len(html))
        return page_record

    # --------------------------------------------------------------- explore
    def _click_refusal(self, candidate: dict[str, Any]) -> str:
        """Why this element must not be clicked (empty string means it may be)."""
        if not candidate.get("visible"):
            return "not visible"
        if candidate.get("disabled"):
            return "disabled"
        if candidate.get("inForm"):
            return "inside a form: a click could submit it"
        if (candidate.get("type") or "") in ("submit", "reset", "image"):
            return "submit control"
        href = candidate.get("href") or ""
        if href and not href.startswith("#"):
            return "navigates to another page (the crawler covers that)"
        text = candidate.get("text") or ""
        if DESTRUCTIVE_TEXT.search(text):
            return f"state-changing label: {text[:40]!r}"
        return ""

    @staticmethod
    def _candidate_label(candidate: dict[str, Any]) -> str:
        return f"{candidate.get('tag', '?')} {(candidate.get('text') or '')[:40]}".strip()

    async def _open_page(self, url: str) -> tuple[Any, list[CapturedRequest]]:
        """A fresh page for one interaction, wired to record what it loads."""
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        assert self._context is not None
        page = await self._context.new_page()
        requests: list[CapturedRequest] = []
        page.on(
            "response",
            lambda response: requests.append(
                CapturedRequest(
                    method=response.request.method,
                    url=response.url,
                    resource_type=response.request.resource_type,
                    status=response.status,
                )
            ),
        )
        page.on("requestfailed", lambda request: self._on_request_failed(requests, request))
        page.on("dialog", lambda dialog: asyncio.ensure_future(_safe_close(dialog.dismiss)))
        page.on("popup", lambda popup: asyncio.ensure_future(_safe_close(popup.close)))
        await page.goto(
            url, wait_until="domcontentloaded", timeout=int(self.options.timeout * 1000)
        )
        with contextlib.suppress(PlaywrightTimeoutError):
            await page.wait_for_load_state(
                "networkidle", timeout=int(self.options.idle_timeout * 1000)
            )
        if self.options.settle:
            await asyncio.sleep(min(self.options.settle, 1.0))
        return page, requests

    async def _click(self, page: Any, candidate: dict[str, Any]) -> bool:
        """Click one previously discovered candidate on ``page``."""
        element = await page.evaluate_handle(
            _CLICK_ELEMENT_JS,
            {"selector": CLICKABLE_SELECTOR, "index": candidate.get("index", 0)},
        )
        handle = element.as_element()
        if handle is None:
            return False
        await handle.click(timeout=int(self.options.timeout * 1000), no_wait_after=True)
        await asyncio.sleep(min(self.options.settle, 1.0))
        with contextlib.suppress(Exception):
            await page.wait_for_load_state("networkidle", timeout=2_000)
        return True

    async def _candidates_after(
        self, url: str, chain: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Reload ``url``, replay ``chain``, and list the controls now visible."""
        page, _ = await self._open_page(url)
        try:
            for candidate in chain:
                if not await self._click(page, candidate):
                    return []
            return await page.evaluate(_CLICK_CANDIDATES_JS, CLICKABLE_SELECTOR) or []
        finally:
            with contextlib.suppress(Exception):
                await page.close()

    def _select(
        self,
        url: str,
        candidates: list[dict[str, Any]],
        used: int,
        budget: int,
        actions: list[ClickAction],
        depth: int,
    ) -> list[dict[str, Any]]:
        """Apply the deny-list, record every refusal, and keep what may be clicked."""
        selected: list[dict[str, Any]] = []
        for candidate in candidates or []:
            reason = self._click_refusal(candidate)
            if reason:
                actions.append(
                    ClickAction(
                        page_url=url,
                        label=self._candidate_label(candidate),
                        skipped_reason=reason,
                        depth=depth,
                    )
                )
                continue
            if used + len(selected) >= budget:
                break
            selected.append(candidate)
        return selected

    async def _run_chain(self, url: str, chain: list[dict[str, Any]]) -> ClickAction:
        """Load ``url`` from scratch, click the whole chain, capture the result."""
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        labels = [self._candidate_label(candidate) for candidate in chain]
        action = ClickAction(
            page_url=url,
            label=" -> ".join(labels),
            selector=CLICKABLE_SELECTOR,
            depth=len(chain),
            chain=labels,
        )
        try:
            page, requests = await self._open_page(url)
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            action.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
            return action
        self._blocked = requests
        self._blocked_keys = set()
        self._seen = 0
        try:
            for candidate in chain:
                if not await self._click(page, candidate):
                    action.skipped_reason = "element disappeared after reload"
                    break
            else:
                action.requests = list(requests)
                action.dom = await page.content()
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            action.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
        except Exception as exc:  # noqa: BLE001 - one bad click never ends the pass
            action.error = f"{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(Exception):
                await page.close()
            if len(action.dom) > self.options.max_html_bytes:
                action.dom = action.dom[: self.options.max_html_bytes]
            if self.state is not None:
                self.state.record_request()
        return action

    async def explore(self, url: str, max_clicks: int | None = None) -> list[ClickAction]:
        """Click a bounded set of non-destructive controls, up to ``explore_depth`` deep.

        Each chain starts from a fresh page load, so one chain can never inherit
        the state of another. Controls inside forms, submit/reset controls,
        anything that navigates, hidden/disabled controls and anything whose
        label suggests a state change are refused and reported as skipped.
        ``explore_clicks`` caps the number of chains, not the number of clicks.
        """
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        budget = self.options.explore_clicks if max_clicks is None else max_clicks
        budget = max(0, min(int(budget), self.options.explore_clicks))
        actions: list[ClickAction] = []
        if budget == 0:
            return actions
        await self.start()
        depth = self.options.explore_depth
        used = 0
        try:
            root = await self._candidates_after(url, [])
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            return [
                ClickAction(
                    page_url=url,
                    label="(discovery)",
                    error=f"{type(exc).__name__}: {str(exc).splitlines()[0]}",
                )
            ]

        frontier: list[list[dict[str, Any]]] = []
        for candidate in self._select(url, root, used, budget, actions, 1):
            if used >= budget:
                break
            action = await self._run_chain(url, [candidate])
            actions.append(action)
            used += 1
            if action.dom:
                frontier.append([candidate])

        while frontier and depth > 1 and used < budget:
            chain = frontier.pop(0)
            try:
                children = await self._candidates_after(url, chain)
            except (PlaywrightError, PlaywrightTimeoutError):
                continue
            for candidate in self._select(url, children, used, budget, actions, len(chain) + 1):
                if used >= budget:
                    break
                new_chain = chain + [candidate]
                action = await self._run_chain(url, new_chain)
                actions.append(action)
                used += 1
                if action.dom and len(new_chain) < depth:
                    frontier.append(new_chain)
        return actions

    # ----------------------------------------------------------------- login
    async def _fill(self, page: Any, field: str, value: str) -> bool:
        """Fill a field given either a CSS selector or a plain field name."""
        selectors = [field] if field[:1] in "#.[" else [f'[name="{field}"]', f"#{field}"]
        for selector in selectors:
            try:
                locator = page.locator(selector).first
                if await locator.count():
                    await locator.fill(value, timeout=int(self.options.timeout * 1000))
                    return True
            except Exception:  # noqa: BLE001 - try the next selector shape
                continue
        return False

    async def login(self, config: LoginConfig, base_url: str) -> LoginOutcome:
        """Fill and submit a JavaScript-built login form, then keep the session."""
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        outcome = LoginOutcome(mode="browser", via="browser", url=config.resolve(base_url))
        started = time.perf_counter()
        await self.start()
        assert self._context is not None
        page = await self._context.new_page()
        page.on("dialog", lambda dialog: asyncio.ensure_future(_safe_close(dialog.dismiss)))
        try:
            await page.goto(
                outcome.url, wait_until="domcontentloaded", timeout=int(self.options.timeout * 1000)
            )
            with contextlib.suppress(PlaywrightTimeoutError):
                await page.wait_for_load_state(
                    "networkidle", timeout=int(self.options.idle_timeout * 1000)
                )
            filled_user = await self._fill(page, config.username_field, config.username)
            filled_pass = await self._fill(page, config.password_field, config.password)
            if not (filled_user and filled_pass):
                outcome.error = "could not find the username or the password field"
                return outcome
            if config.submit:
                await page.click(config.submit, timeout=int(self.options.timeout * 1000))
            else:
                await page.keyboard.press("Enter")
            with contextlib.suppress(PlaywrightTimeoutError):
                await page.wait_for_load_state("networkidle", timeout=int(self.options.timeout * 1000))
            await asyncio.sleep(min(self.options.settle, 1.5))
            outcome.final_url = page.url
            outcome.status = 200
            outcome.cookies = {
                cookie["name"]: cookie["value"] for cookie in await self._context.cookies()
            }
            if config.success_selector and await page.locator(config.success_selector).count():
                outcome.ok = True
                outcome.note = "success selector present"
            elif config.failure_selector and await page.locator(config.failure_selector).count():
                outcome.note = "failure marker present"
            elif config.success_url_contains and config.success_url_contains in page.url:
                outcome.ok = True
                outcome.note = "landed on the success URL"
            elif not await page.locator('input[type="password"]').count():
                outcome.ok = True
                outcome.note = "the login form is gone"
            else:
                outcome.note = "the login form is still on the page"
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            outcome.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
        except Exception as exc:  # noqa: BLE001
            outcome.error = f"{type(exc).__name__}: {exc}"
        finally:
            with contextlib.suppress(Exception):
                await page.close()
            outcome.elapsed = time.perf_counter() - started
        return outcome

    async def cookies(self) -> dict[str, str]:
        """Cookies the browser currently holds (for handing the session to HTTP)."""
        if self._context is None:
            return {}
        try:
            return {cookie["name"]: cookie["value"] for cookie in await self._context.cookies()}
        except Exception:  # noqa: BLE001
            return {}

    # ----------------------------------------------------------------- probe
    async def probe_execution(self, url: str, marker: str, *, settle: float | None = None) -> DomProbeOutcome:
        """Load ``url`` and report whether the page executed the injected payload.

        The caller puts a payload in the URL; this method only observes. It never
        submits a form, never types, and it dismisses (and records) any dialog so
        a ``alert()``-style payload cannot block the run.
        """
        outcome = DomProbeOutcome(url=url, marker=marker)
        started = time.perf_counter()
        await self.start()
        assert self._context is not None

        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        if self.cancel is not None and getattr(self.cancel, "is_cancelled", False):
            outcome.error = "cancelled"
            return outcome

        page = await self._context.new_page()
        self._blocked = []
        self._blocked_keys = set()
        self._seen = 0
        dialogs: list[str] = []

        def on_dialog(dialog: Any) -> None:
            with contextlib.suppress(Exception):
                dialogs.append(f"{dialog.type}: {str(dialog.message)[:120]}")
            asyncio.ensure_future(_safe_close(dialog.dismiss))

        page.on("dialog", on_dialog)
        page.on("popup", lambda popup: asyncio.ensure_future(_safe_close(popup.close)))
        try:
            await page.add_init_script("window.__zs_probe = null;")
            await page.goto(
                url, wait_until="domcontentloaded", timeout=int(self.options.timeout * 1000)
            )
            with contextlib.suppress(PlaywrightTimeoutError):
                await page.wait_for_load_state(
                    "networkidle", timeout=int(self.options.idle_timeout * 1000)
                )
            await asyncio.sleep(settle if settle is not None else min(self.options.settle, 1.5))
            value = await page.evaluate("() => window.__zs_probe")
            outcome.executed = str(value) == marker or bool(dialogs)
            outcome.injected = bool(
                await page.evaluate("(id) => !!document.getElementById(id)", f"zs-{marker}")
            )
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            outcome.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
        except Exception as exc:  # noqa: BLE001
            outcome.error = f"{type(exc).__name__}: {exc}"
        finally:
            outcome.dialogs = dialogs
            with contextlib.suppress(Exception):
                await page.close()
            outcome.elapsed = time.perf_counter() - started
            if self.state is not None:
                self.state.record_request()
        return outcome

    # ------------------------------------------------------------ typed probe
    async def _submit_first_safe_form(self, page: Any) -> bool:
        """Submit the first form whose action passes the destructive deny-list."""
        forms = page.locator("form")
        count = min(await forms.count(), 3)
        for index in range(count):
            form = forms.nth(index)
            action = (await form.get_attribute("action")) or ""
            if action and DESTRUCTIVE_PATH.search(action):
                continue
            button = form.locator('button[type="submit"], input[type="submit"], button')
            try:
                if await button.count():
                    await button.first.click(timeout=int(self.options.timeout * 1000))
                    return True
            except Exception:  # noqa: BLE001 - try the next form
                continue
        return False

    async def probe_typed(
        self,
        url: str,
        marker: str,
        *,
        allow_submit: bool = False,
        settle: float | None = None,
    ) -> DomProbeOutcome:
        """Type an inert marker payload into the page's fields and watch the DOM.

        Nothing is typed into password, file, checkbox or radio inputs. With
        ``allow_submit`` (``--submit-forms``) the first form whose action passes
        the destructive deny-list is submitted, once, and the resulting DOM is
        checked again - that is the only way a typed value reaches a server-side
        render and comes back as markup.
        """
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeoutError

        payload = f'"><img src=x id=zs-{marker} onerror="window.__zs_probe=\'{marker}\'">'
        outcome = DomProbeOutcome(url=url, marker=marker, typed=True)
        started = time.perf_counter()
        await self.start()
        assert self._context is not None
        page = await self._context.new_page()
        dialogs: list[str] = []

        def on_dialog(dialog: Any) -> None:
            with contextlib.suppress(Exception):
                dialogs.append(f"{dialog.type}: {str(dialog.message)[:120]}")
            asyncio.ensure_future(_safe_close(dialog.dismiss))

        page.on("dialog", on_dialog)
        page.on("popup", lambda popup: asyncio.ensure_future(_safe_close(popup.close)))

        async def check() -> None:
            value = await page.evaluate("() => window.__zs_probe")
            outcome.executed = outcome.executed or str(value) == marker or bool(dialogs)
            outcome.injected = outcome.injected or bool(
                await page.evaluate("(id) => !!document.getElementById(id)", f"zs-{marker}")
            )

        try:
            await page.add_init_script("window.__zs_probe = null;")
            await page.goto(
                url, wait_until="domcontentloaded", timeout=int(self.options.timeout * 1000)
            )
            with contextlib.suppress(PlaywrightTimeoutError):
                await page.wait_for_load_state(
                    "networkidle", timeout=int(self.options.idle_timeout * 1000)
                )
            fields = page.locator(
                'input[type="text"], input[type="search"], input:not([type]), textarea'
            )
            for index in range(min(await fields.count(), 5)):
                try:
                    await fields.nth(index).fill(payload)
                    outcome.filled += 1
                except Exception:  # noqa: BLE001 - a field we cannot fill is skipped
                    continue
            await asyncio.sleep(settle if settle is not None else min(self.options.settle, 1.0))
            await check()
            if allow_submit and outcome.filled and not outcome.executed:
                outcome.submitted = await self._submit_first_safe_form(page)
                if outcome.submitted:
                    with contextlib.suppress(PlaywrightTimeoutError):
                        await page.wait_for_load_state(
                            "networkidle", timeout=int(self.options.timeout * 1000)
                        )
                    await asyncio.sleep(min(self.options.settle, 1.5))
                    await check()
        except (PlaywrightError, PlaywrightTimeoutError) as exc:
            outcome.error = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
        except Exception as exc:  # noqa: BLE001
            outcome.error = f"{type(exc).__name__}: {exc}"
        finally:
            outcome.dialogs = dialogs
            with contextlib.suppress(Exception):
                await page.close()
            outcome.elapsed = time.perf_counter() - started
            if self.state is not None:
                self.state.record_request()
        return outcome

    async def render_many(self, urls: list[str]) -> RenderReport:
        """Render up to ``max_pages`` URLs, sequentially, then shut the browser down."""
        report = RenderReport()
        started = time.perf_counter()
        await self.start()
        try:
            for url in urls:
                if len(report.pages) >= self.options.max_pages:
                    break
                if self.cancel is not None and getattr(self.cancel, "is_cancelled", False):
                    report.notes.append("rendering cancelled")
                    break
                page = await self.render(url)
                report.pages.append(page)
                if page.error and not page.html:
                    report.notes.append(f"{url}: {page.error}")
                elif page.error:
                    report.notes.append(f"{url}: {page.error} (partial DOM kept)")
                if self.options.explore and page.html:
                    clicks = await self.explore(url)
                    report.clicks.extend(clicks)
                    clicked = [action for action in clicks if action.dom]
                    if clicked:
                        report.notes.append(
                            f"{url}: {len(clicked)} control(s) clicked, "
                            f"{sum(len(a.requests) for a in clicked)} request(s) observed"
                        )
        finally:
            await self.close()
            report.elapsed = time.perf_counter() - started
        return report


async def _safe_close(callback: Any) -> None:
    # A dialog or popup we cannot dismiss is not fatal: the page still closes.
    with contextlib.suppress(Exception):
        await callback()


async def _safe_content(page: Any) -> str:
    try:
        return await page.content()
    except Exception:  # noqa: BLE001
        return ""


def render_summary_line(report: RenderReport) -> str:
    """One-line summary used in notes, reports and the CLI plan."""
    return report.describe()


def same_origin(url: str, base_url: str) -> bool:
    """True when ``url`` shares scheme, host and port with ``base_url``."""
    try:
        left, right = urlsplit(url), urlsplit(base_url)
    except ValueError:
        return False
    return (
        left.scheme == right.scheme
        and (left.hostname or "").lower() == (right.hostname or "").lower()
        and (left.port or 0) == (right.port or 0)
    )
