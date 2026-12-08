"""Automated login: turn a credential profile into a live session.

The auth profile (see :mod:`zerospecter.core.auth`) can carry a ``login:`` block.
With it, ZeroSpecter performs one login itself, before crawling, and hands the
resulting cookies to both transports - the HTTP client and the headless browser.

Two shapes are supported:

* ``mode: form`` - the classic HTML login form (``POST`` ``application/x-www-form-urlencoded``);
* ``mode: json`` - a JSON API endpoint (``POST`` ``application/json``).

``mode: browser`` fills the form in Chromium instead, for pages whose login is
built by JavaScript; that path lives in :meth:`BrowserRenderer.login`.

Rules this module keeps:

* credentials never appear in a note, a report, a log line or a repr;
* a failed login is reported as a failure, never silently ignored;
* the login request obeys the same scope, rate limits and budgets as any other;
* a login does not widen scope: cookies are scoped to the target host.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

LOGGER = __import__("logging").getLogger("zerospecter.login")


def apply_session(client: Any, cookies: dict[str, str]) -> None:
    """Make every later request from ``client`` carry ``cookies``.

    A cookie jar is not enough: aiohttp's jar ignores cookies whose host is an IP
    literal, and a login can answer before the jar sees it. The session therefore
    also goes into the client's default headers, which every request inherits.
    """
    if not cookies:
        return
    from .auth import parse_cookie_string

    existing = parse_cookie_string(client.config.extra_headers.get("Cookie", ""))
    merged = {**existing, **cookies}
    client.set_default_headers(
        {"Cookie": "; ".join(f"{name}={value}" for name, value in merged.items())}
    )

#: Login modes understood by the CLI and the profile loader.
LOGIN_MODES = ("form", "json", "browser")

#: Keys accepted inside the auth profile's ``login:`` block.
LOGIN_KEYS = frozenset(
    {
        "url",
        "username",
        "password",
        "username_field",
        "password_field",
        "submit",
        "mode",
        "method",
        "extra_fields",
        "success_url_contains",
        "failure_text",
        "success_selector",
        "failure_selector",
    }
)

#: Field names that must never be echoed in a report.
SECRET_KEYS = frozenset({"username", "password"})


class LoginError(ValueError):
    """The login block is unusable. Messages never include credential values."""


@dataclass(slots=True)
class LoginConfig:
    """One login to perform, parsed from the auth profile."""

    url: str
    username: str = ""
    password: str = ""
    username_field: str = "username"
    password_field: str = "password"
    submit: str = ""
    mode: str = "form"
    method: str = "POST"
    extra_fields: dict[str, str] = field(default_factory=dict)
    success_url_contains: str = ""
    failure_text: str = ""
    success_selector: str = ""
    failure_selector: str = ""

    # ------------------------------------------------------------- validation
    def __post_init__(self) -> None:
        self.mode = (self.mode or "form").strip().lower()
        if self.mode not in LOGIN_MODES:
            raise LoginError(f"login mode must be one of: {', '.join(LOGIN_MODES)}")
        self.method = (self.method or "POST").strip().upper()
        if self.method not in ("POST", "PUT", "PATCH"):
            raise LoginError("login method must be POST, PUT or PATCH")
        if not self.url:
            raise LoginError("login needs a url")
        if not self.username or not self.password:
            raise LoginError("login needs a username and a password")

    @property
    def absolute_url(self) -> str:
        """``url`` as given; relative values are resolved by the caller."""
        return self.url

    def resolve(self, base_url: str) -> str:
        if self.url.startswith(("http://", "https://")):
            return self.url
        return urljoin(base_url, self.url)

    # ---------------------------------------------------------------- reports
    def describe(self) -> str:
        """What will be attempted, with no credential value in it."""
        where = self.url
        parts = urlsplit(where)
        if parts.path:
            where = parts.path + (f"?{parts.query}" if parts.query else "")
        return (
            f"{self.mode} {self.method} {where} "
            f"(fields {self.username_field!r}/{self.password_field!r})"
        )

    def redacted(self) -> dict[str, Any]:
        """Report-safe view: everything except the credential values."""
        payload = {
            "url": self.url,
            "mode": self.mode,
            "method": self.method,
            "username_field": self.username_field,
            "password_field": self.password_field,
            "submit": self.submit,
            "success_url_contains": self.success_url_contains,
            "failure_text": self.failure_text,
            "success_selector": self.success_selector,
            "failure_selector": self.failure_selector,
            "extra_fields": sorted(self.extra_fields),
        }
        return payload

    def __repr__(self) -> str:  # never leak values through a traceback
        return f"LoginConfig({self.describe()})"


@dataclass(slots=True)
class LoginOutcome:
    """What the login attempt did, in report-safe terms."""

    ok: bool = False
    mode: str = ""
    url: str = ""
    status: int = 0
    final_url: str = ""
    cookies: dict[str, str] = field(default_factory=dict)
    note: str = ""
    error: str = ""
    elapsed: float = 0.0
    via: str = ""

    def describe(self) -> str:
        if self.error:
            return f"login failed: {self.error}"
        if not self.ok:
            return f"login failed: {self.note or 'no success signal'}"
        origin = f" via {self.via}" if self.via else ""
        count = len(self.cookies)
        return f"logged in{origin} ({count} cookie(s))"

    def redacted(self) -> dict[str, Any]:
        """Report-safe view: cookie names only, never values."""
        return {
            "ok": self.ok,
            "mode": self.mode,
            "url": self.url,
            "status": self.status,
            "final_url": self.final_url,
            "via": self.via,
            "cookie_names": sorted(self.cookies),
            "note": self.note,
            "error": self.error,
            "elapsed": round(self.elapsed, 2),
        }

    def __repr__(self) -> str:
        return f"LoginOutcome({self.describe()})"


def parse_login(mapping: Any, base_url: str = "") -> LoginConfig:
    """Build a :class:`LoginConfig` from a profile's ``login:`` block."""
    if not isinstance(mapping, dict):
        raise LoginError("'login' must be a mapping")
    unknown = set(mapping) - LOGIN_KEYS
    if unknown:
        raise LoginError("unknown key(s) in 'login': " + ", ".join(sorted(str(k) for k in unknown)))

    def text(key: str, default: str = "") -> str:
        value = mapping.get(key, default)
        if value is None:
            return default
        if isinstance(value, (dict, list)):
            raise LoginError(f"'login.{key}' must be a scalar value")
        return str(value)

    extra = mapping.get("extra_fields") or {}
    if not isinstance(extra, dict):
        raise LoginError("'login.extra_fields' must be a mapping of name to value")

    url = text("url")
    if url and base_url and not url.startswith(("http://", "https://")):
        url = urljoin(base_url, url)
    return LoginConfig(
        url=url,
        username=text("username"),
        password=text("password"),
        username_field=text("username_field", "username") or "username",
        password_field=text("password_field", "password") or "password",
        submit=text("submit"),
        mode=text("mode", "form") or "form",
        method=text("method", "POST") or "POST",
        extra_fields={str(k): str(v) for k, v in extra.items()},
        success_url_contains=text("success_url_contains"),
        failure_text=text("failure_text"),
        success_selector=text("success_selector"),
        failure_selector=text("failure_selector"),
    )


def cookies_from_headers(result: Any) -> dict[str, str]:
    """``name -> value`` from a response's ``Set-Cookie`` header(s).

    Read straight from the header instead of the client's cookie jar: aiohttp's
    jar ignores cookies whose host is an IP literal, which is exactly what a
    local fixture (and a hardened internal host) looks like.
    """
    raw = ""
    header = getattr(result, "header", None)
    if callable(header):
        raw = header("set-cookie") or ""
    cookies: dict[str, str] = {}
    for chunk in str(raw).split("\n"):
        first = chunk.split(";", 1)[0].strip()
        if not first or "=" not in first:
            continue
        name, _, value = first.partition("=")
        if name.strip():
            cookies[name.strip()] = value.strip()
    return cookies


def _looks_logged_out(body: str, config: LoginConfig) -> bool:
    """Heuristics that work over plain HTML (no CSS engine)."""
    if config.failure_text and config.failure_text.lower() in (body or "").lower():
        return True
    lowered = (body or "").lower()
    # A page that still carries a password input is almost always the login form.
    return 'type="password"' in lowered or "type='password'" in lowered


async def http_login(client: Any, config: LoginConfig, base_url: str) -> LoginOutcome:
    """Perform the login over HTTP and return the cookies it produced.

    ``client`` is an :class:`~zerospecter.core.net.AsyncHttpClient`; its session
    keeps the cookies it receives, so the crawl that follows is authenticated
    without any further plumbing.
    """
    outcome = LoginOutcome(mode=config.mode, via="http", url=config.resolve(base_url))
    started = time.perf_counter()
    try:
        before = set(client.cookies_for(outcome.url))
        payload: Any
        headers: dict[str, str] = {}
        if config.mode == "json":
            payload = {
                config.username_field: config.username,
                config.password_field: config.password,
                **config.extra_fields,
            }
            data = json.dumps(payload)
            headers["Content-Type"] = "application/json"
        else:
            data = {
                config.username_field: config.username,
                config.password_field: config.password,
                **config.extra_fields,
            }
        result = await client.request(
            config.method,
            outcome.url,
            data=data,
            headers=headers or None,
            allow_redirects=True,
        )
        outcome.status = result.status
        outcome.final_url = result.final_url or result.url
        early_cookies = cookies_from_headers(result)
        if result.error:
            if result.error.startswith("redirect") and early_cookies:
                outcome.note = result.error
            else:
                outcome.error = result.error
                return outcome
        if result.status in (401, 403):
            outcome.error = f"the server rejected the credentials (HTTP {result.status})"
            return outcome
        if result.status >= 400:
            outcome.error = f"HTTP {result.status} from the login endpoint"
            return outcome
        cookies = {
            **cookies_from_headers(result),
            **{k: v for k, v in (client.cookies_for(outcome.final_url) or {}).items()},
        }
        outcome.cookies = dict(cookies)
        if outcome.cookies:
            apply_session(client, outcome.cookies)
        gained = sorted(set(outcome.cookies) - before)
        success_url = config.success_url_contains
        if success_url and success_url in outcome.final_url:
            outcome.ok = True
        elif gained:
            outcome.ok = True
            outcome.note = f"new cookie(s): {', '.join(gained)}"
        elif not config.success_url_contains and result.status < 400 and config.mode == "json":
            outcome.ok = True
            outcome.note = "the API accepted the credentials"
        elif _looks_logged_out(result.body, config):
            outcome.ok = False
            outcome.note = "the response still looks like a login form"
        else:
            outcome.ok = bool(result.status < 400 and outcome.cookies)
            outcome.note = outcome.note or "no session cookie and no success marker"
        return outcome
    except Exception as exc:  # noqa: BLE001 - a login failure must not abort the scan
        outcome.error = f"{type(exc).__name__}: {exc}"
        return outcome
    finally:
        outcome.elapsed = time.perf_counter() - started
