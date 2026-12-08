"""Opt-in form submission with safe canary values.

Submitting a form writes to the target: it creates rows, sends mail, opens
tickets. That is why this module is opt-in behind ``--submit-forms``, why every
submission is recorded in full in the report, and why a hard deny-list refuses
anything that looks destructive before a single byte is sent.

What is always refused, regardless of flags:

* a form whose action path mentions a destructive verb (delete, remove, pay,
  transfer, order, checkout, cancel, logout, reset, revoke, unsubscribe...);
* a form that carries a field with such a name, or a credential field
  (password, card, iban, ssn, account...);
* a method other than GET or POST;
* the same form twice: one submission per form, ever.

Everything else gets canary values: a marker that is obviously a test value
(``zs-canary-...`` / ``zs.canary@example.invalid``), never a real-looking one.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

#: Field names that make a form off-limits.
DESTRUCTIVE_FIELD = re.compile(
    r"(delete|remove|destroy|drop|purge|pay|payment|transfer|order|purchase|checkout|buy"
    r"|cancel|logout|sign_?out|signoff|reset|passw|account|credit|card|iban|ssn|revoke"
    r"|unsubscribe|deactivate|deletion|refund|withdraw|approve|confirm|close|archive)",
    re.IGNORECASE,
)

#: Paths that make an endpoint off-limits.
DESTRUCTIVE_PATH = re.compile(
    r"(delete|remove|destroy|drop|purge|/pay|payment|transfer|/order|checkout|/buy"
    r"|/cancel|logout|signout|sign-out|/reset|revoke|unsubscribe|deactivate|refund"
    r"|withdraw|/close|archive)",
    re.IGNORECASE,
)

#: Methods that are allowed to carry a canary submission.
SAFE_METHODS = frozenset({"GET", "POST"})

CANARY_EMAIL = "zs.canary@example.invalid"
CANARY_URL = "https://example.invalid/zs-canary"


@dataclass(slots=True)
class FormTarget:
    """One discovered form, with the decision already made about it."""

    url: str
    method: str
    fields: list[str] = field(default_factory=list)
    refused: str = ""

    @property
    def allowed(self) -> bool:
        return not self.refused

    def describe(self) -> str:
        state = f"refused: {self.refused}" if self.refused else "allowed"
        return f"{self.method} {self.url} [{', '.join(self.fields)}] ({state})"


@dataclass(slots=True)
class FormSubmission:
    """Exactly what was sent, and what came back."""

    url: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)
    status: int = 0
    final_url: str = ""
    refused: str = ""
    error: str = ""
    elapsed: float = 0.0

    @property
    def sent(self) -> bool:
        return not self.refused and not self.error

    def describe(self) -> str:
        if self.refused:
            return f"refused: {self.refused}"
        if self.error:
            return f"error: {self.error}"
        return f"{self.method} {self.url} -> HTTP {self.status} ({len(self.fields)} field(s))"

    def redacted(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "fields": dict(self.fields),
            "status": self.status,
            "final_url": self.final_url,
            "refused": self.refused,
            "error": self.error,
            "elapsed": round(self.elapsed, 2),
        }


def canary_for(name: str) -> str:
    """An obviously synthetic value for one field."""
    lowered = (name or "").lower()
    if any(word in lowered for word in ("email", "mail", "e-mail")):
        return CANARY_EMAIL
    if any(word in lowered for word in ("url", "link", "website", "homepage")):
        return CANARY_URL
    if any(word in lowered for word in ("phone", "tel", "mobile", "msisdn")):
        return "1000000000"
    if any(word in lowered for word in ("date", "birth")):
        return "2000-01-01"
    if any(word in lowered for word in ("time",)):
        return "12:00"
    if any(word in lowered for word in ("number", "amount", "qty", "quantity", "age", "count")):
        return "1"
    if any(word in lowered for word in ("search", "query", "q", "term", "keyword")):
        return "zs-canary"
    return f"zs-canary-{secrets.token_hex(3)}"


def classify_form(form: Any, base_url: str) -> FormTarget:
    """Decide whether one discovered form may be submitted at all."""
    action = getattr(form, "action", "") or "/"
    method = (getattr(form, "method", "") or "GET").upper()
    fields = [str(name) for name in getattr(form, "fields", []) or []]
    url = action if action.startswith(("http://", "https://")) else urljoin(base_url, action)
    target = FormTarget(url=url, method=method, fields=fields)

    if method not in SAFE_METHODS:
        target.refused = f"method {method} is not GET or POST"
        return target
    path = urlsplit(url).path or "/"
    if DESTRUCTIVE_PATH.search(path):
        target.refused = f"destructive endpoint path {path!r}"
        return target
    bad = [name for name in fields if DESTRUCTIVE_FIELD.search(name)]
    if bad:
        target.refused = f"destructive or credential field(s): {', '.join(sorted(bad))}"
        return target
    if not fields:
        target.refused = "no named fields to fill"
        return target
    return target


def plan_submissions(forms: list[Any], base_url: str, limit: int) -> list[FormTarget]:
    """Classify every form, keep the first ``limit`` allowed ones, dedupe by shape."""
    planned: list[FormTarget] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    allowed = 0
    for form in forms:
        target = classify_form(form, base_url)
        key = (target.method, target.url, tuple(sorted(target.fields)))
        if target.allowed:
            if key in seen:
                continue
            if allowed >= limit:
                continue
            seen.add(key)
            allowed += 1
        planned.append(target)
    return planned


def fill_fields(target: FormTarget) -> dict[str, str]:
    """Canary values for every field, with one marker per submission."""
    marker = secrets.token_hex(3)
    values: dict[str, str] = {}
    for name in target.fields:
        lowered = name.lower()
        if any(word in lowered for word in ("search", "query", "q", "term", "keyword")):
            values[name] = f"zs-canary-{marker}"
        elif "email" in lowered or "mail" in lowered:
            values[name] = CANARY_EMAIL
        else:
            values[name] = canary_for(name)
            if values[name].startswith("zs-canary-"):
                values[name] = f"zs-canary-{marker}"
    return values


async def submit_forms(
    client: Any,
    targets: list[FormTarget],
    *,
    delay: float = 2.0,
    cancel: Any = None,
) -> list[FormSubmission]:
    """Submit each allowed form once, one at a time, with a pause between."""
    results: list[FormSubmission] = []
    for index, target in enumerate(targets):
        if target.refused:
            results.append(
                FormSubmission(url=target.url, method=target.method, refused=target.refused)
            )
            continue
        if cancel is not None and getattr(cancel, "is_cancelled", False):
            results.append(
                FormSubmission(url=target.url, method=target.method, error="cancelled")
            )
            continue
        if index and delay:
            await asyncio.sleep(min(delay, 30.0))
        submission = FormSubmission(
            url=target.url, method=target.method, fields=fill_fields(target)
        )
        started = time.perf_counter()
        try:
            if target.method == "GET":
                separator = "&" if "?" in target.url else "?"
                query = urlencode(submission.fields)
                result = await client.get(f"{target.url}{separator}{query}")
            else:
                result = await client.post(target.url, data=submission.fields)
            submission.status = result.status
            submission.final_url = result.final_url or result.url
            if result.error:
                submission.error = result.error
        except Exception as exc:  # noqa: BLE001 - one bad form never ends the pass
            submission.error = f"{type(exc).__name__}: {exc}"
        finally:
            submission.elapsed = time.perf_counter() - started
        results.append(submission)
    return results
