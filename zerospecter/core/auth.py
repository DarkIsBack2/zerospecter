"""Authenticated scanning: cookies and headers for the HTTP client and the browser.

Many findings live behind a login. This module loads a small credential profile
once and hands it to both transports, so the crawl, the checks and the headless
browser all see the same session - without the values ever reaching a report, a
log line or a terminal.

Three sources, in the order the CLI resolves them:

* ``--auth-file path`` (YAML or JSON) - ``headers:``, ``cookies:`` or a single
  ``cookie:`` string;
* ``--header "Name: value"`` (repeatable) and ``--cookie "k=v; k2=v2"``;
* environment: ``ZEROSPECTER_AUTH_FILE``, ``ZEROSPECTER_AUTH_HEADER``,
  ``ZEROSPECTER_COOKIE``.

Scope and safety are unchanged: a session lets the scanner see what that user
sees, nothing more. The profile is attached to :class:`ScanOptions` with
``exclude=True``, so it is absent from the report's ``config_snapshot``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

ENV_AUTH_FILE = "ZEROSPECTER_AUTH_FILE"
ENV_AUTH_HEADER = "ZEROSPECTER_AUTH_HEADER"
ENV_COOKIE = "ZEROSPECTER_COOKIE"

#: Header names that must never be echoed back in evidence or notes.
SENSITIVE_HEADERS = frozenset(
    {"authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token", "proxy-authorization"}
)


class AuthError(ValueError):
    """A credential profile could not be read. Messages never include values."""


def parse_cookie_string(value: str) -> dict[str, str]:
    """``"a=1; b=2"`` -> ``{"a": "1", "b": "2"}`` (values kept verbatim)."""
    cookies: dict[str, str] = {}
    for chunk in (value or "").split(";"):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        name, _, raw = item.partition("=")
        name = name.strip()
        if name:
            cookies[name] = raw.strip()
    return cookies


def parse_header_string(value: str) -> tuple[str, str]:
    """``"Name: value"`` -> ``("Name", "value")``."""
    name, sep, raw = (value or "").partition(":")
    if not sep or not name.strip():
        raise AuthError("headers must be given as 'Name: value'")
    return name.strip(), raw.strip()


@dataclass(frozen=True, slots=True)
class AuthProfile:
    """Cookies and headers applied to every request, in both transports."""

    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    source: str = ""
    #: The raw ``login:`` block, if the profile carries one (see core/login.py).
    login: dict[str, Any] | None = None

    # ------------------------------------------------------------- transport
    def http_headers(self) -> dict[str, str]:
        """Headers for :class:`~zerospecter.core.net.AsyncHttpClient`."""
        headers = {name: value for name, value in self.headers.items() if name.lower() != "cookie"}
        existing = next(
            (value for name, value in self.headers.items() if name.lower() == "cookie"), ""
        )
        if self.cookies:
            merged = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
            headers["Cookie"] = f"{existing}; {merged}" if existing else merged
        elif existing:
            headers["Cookie"] = existing
        return headers

    def browser_headers(self) -> dict[str, str]:
        """Headers for the browser context (cookies go through the cookie jar)."""
        return {name: value for name, value in self.headers.items() if name.lower() != "cookie"}

    def browser_cookies(self, base_url: str) -> list[dict[str, Any]]:
        """Playwright ``add_cookies`` payloads, scoped to the target origin."""
        parts = urlsplit(base_url)
        if not parts.hostname:
            return []
        payload: list[dict[str, Any]] = []
        for name, value in self.cookies.items():
            payload.append(
                {
                    "name": name,
                    "value": value,
                    "domain": parts.hostname,
                    "path": "/",
                    "secure": parts.scheme == "https",
                    "httpOnly": False,
                    "sameSite": "Lax",
                }
            )
        return payload

    # --------------------------------------------------------------- reports
    @property
    def empty(self) -> bool:
        return not self.headers and not self.cookies

    def describe(self) -> str:
        """Safe description: counts and source, never a value."""
        if self.empty:
            return "no session"
        parts = []
        if self.headers:
            parts.append(f"{len(self.headers)} header(s)")
        if self.cookies:
            parts.append(f"{len(self.cookies)} cookie(s)")
        origin = f" from {self.source}" if self.source else ""
        return f"{' + '.join(parts)}{origin}"

    def with_cookies(self, cookies: dict[str, str], source: str = "") -> AuthProfile:
        """A copy of this profile with extra cookies (after a login)."""
        if not cookies:
            return self
        merged = {**self.cookies, **cookies}
        return AuthProfile(
            headers=dict(self.headers),
            cookies=merged,
            source=source or self.source,
            login=self.login,
        )

    def login_config(self, base_url: str = "") -> Any:
        """Parse the profile's ``login:`` block, or ``None`` when there is none."""
        if not self.login:
            return None
        from .login import parse_login

        return parse_login(self.login, base_url)

    def redacted_names(self) -> dict[str, list[str]]:
        """Header/cookie names only - what a report may record."""
        return {
            "headers": sorted(self.headers),
            "cookies": sorted(self.cookies),
        }

    def __repr__(self) -> str:  # never leak values through a traceback or debug print
        return f"AuthProfile({self.describe()})"


def _coerce_mapping(value: Any, label: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise AuthError(f"'{label}' must be a mapping of name to value")
    result: dict[str, str] = {}
    for name, raw in value.items():
        if raw is None:
            continue
        if not isinstance(name, str) or not name.strip():
            raise AuthError(f"'{label}' contains an invalid name")
        if isinstance(raw, (dict, list)):
            raise AuthError(f"'{label}.{name}' must be a scalar value")
        result[name.strip()] = str(raw)
    return result


def load_auth_file(path: str | Path) -> AuthProfile:
    """Read a YAML or JSON credential profile."""
    target = Path(path).expanduser()
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuthError(f"cannot read the auth file {target}: {exc.strerror}") from exc

    payload: Any
    suffix = target.suffix.lower()
    try:
        if suffix == ".json":
            payload = json.loads(text)
        else:
            payload = yaml.safe_load(text)
    except (yaml.YAMLError, json.JSONDecodeError) as exc:
        raise AuthError(f"the auth file {target} is not valid YAML or JSON: {type(exc).__name__}") from exc

    if payload is None:
        raise AuthError(f"the auth file {target} is empty")
    if not isinstance(payload, dict):
        raise AuthError(f"the auth file {target} must contain a mapping")

    headers = _coerce_mapping(payload.get("headers"), "headers")
    cookies = _coerce_mapping(payload.get("cookies"), "cookies")
    if payload.get("cookie"):
        if not isinstance(payload["cookie"], str):
            raise AuthError("'cookie' must be a string like 'session=abc; csrf=def'")
        cookies.update(parse_cookie_string(payload["cookie"]))
    if payload.get("authorization"):
        if not isinstance(payload["authorization"], str):
            raise AuthError("'authorization' must be a string")
        headers.setdefault("Authorization", payload["authorization"])

    login = payload.get("login")
    if login is not None and not isinstance(login, dict):
        raise AuthError("'login' must be a mapping")
    unknown = set(payload) - {"headers", "cookies", "cookie", "authorization", "login"}
    if unknown:
        raise AuthError(
            "unknown key(s) in the auth file: " + ", ".join(sorted(str(key) for key in unknown))
        )
    if not headers and not cookies and not login:
        raise AuthError(f"the auth file {target} contains no headers, cookies or login block")
    return AuthProfile(headers=headers, cookies=cookies, source=str(target), login=login)


def profile_from_cli(
    header_lines: list[str] | None = None,
    cookie_string: str | None = None,
) -> AuthProfile | None:
    """Build a profile from ``--header`` / ``--cookie`` flags."""
    headers: dict[str, str] = {}
    for line in header_lines or []:
        name, value = parse_header_string(line)
        headers[name] = value
    cookies = parse_cookie_string(cookie_string or "")
    if not headers and not cookies:
        return None
    return AuthProfile(headers=headers, cookies=cookies, source="command line")


def resolve_auth(
    path: str | None = None,
    header_lines: list[str] | None = None,
    cookie_string: str | None = None,
    environ: dict[str, str] | None = None,
) -> AuthProfile | None:
    """Resolve one profile from flags first, then the environment.

    Flags win over the environment so a single run can override a shell default.
    A file and inline flags are merged: the file supplies the session, the flags
    can add or replace one header or cookie without editing it.
    """
    env = os.environ if environ is None else environ
    profile: AuthProfile | None = None
    file_path = path or env.get(ENV_AUTH_FILE) or ""
    if file_path:
        profile = load_auth_file(file_path)

    inline_headers: list[str] = list(header_lines or [])
    if not header_lines and env.get(ENV_AUTH_HEADER):
        inline_headers = [env[ENV_AUTH_HEADER]]
    inline_cookies = cookie_string or env.get(ENV_COOKIE) or ""
    if inline_headers or inline_cookies:
        inline = profile_from_cli(inline_headers, inline_cookies)
        if inline is not None:
            if profile is None:
                profile = inline
            else:
                merged_headers = {**profile.headers, **inline.headers}
                merged_cookies = {**profile.cookies, **inline.cookies}
                profile = AuthProfile(
                    headers=merged_headers,
                    cookies=merged_cookies,
                    source=f"{profile.source} + command line",
                )
    return profile


def strip_sensitive(headers: dict[str, str]) -> dict[str, str]:
    """Drop credential headers from a header map that is about to be reported."""
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in SENSITIVE_HEADERS
    }
