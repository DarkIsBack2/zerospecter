"""Host header trust: the four header names, and link vs body context."""

from __future__ import annotations

import pytest

from zerospecter.checks.base import CheckContext
from zerospecter.checks.configuration import HostHeaderCheck, _canary_in_url_attribute
from zerospecter.core.models import HttpResult, Severity


class FakeHttp:
    """Answers with a body built from whatever host header the check sent."""

    def __init__(self, template: str, location: str = "") -> None:
        self.template = template
        self.location = location
        self.seen: list[dict[str, str]] = []

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def request(self, method, url, headers=None, data=None, allow_redirects=None):
        self.seen.append(dict(headers or {}))
        host = (headers or {}).get("X-Forwarded-Host") or (headers or {}).get("Host", "")
        return HttpResult(
            url=url,
            status=200 if not self.location else 302,
            body=self.template.format(host=host),
            headers={"location": self.location} if self.location else {},
        )


def ctx_for(http: FakeHttp) -> CheckContext:
    return CheckContext(http=http, base_url="http://example.test/")


@pytest.mark.asyncio
async def test_host_header_in_an_absolute_link_is_high():
    http = FakeHttp('<a href="http://{host}/login">sign in</a>')
    findings = await HostHeaderCheck(ctx_for(http)).run()
    assert findings
    assert findings[0].severity is Severity.HIGH
    assert "absolute link" in findings[0].title
    assert "Host" in findings[0].evidence


@pytest.mark.asyncio
async def test_host_header_in_plain_body_is_medium():
    http = FakeHttp("<p>you came from {host}</p>")
    findings = await HostHeaderCheck(ctx_for(http)).run()
    assert findings
    assert findings[0].severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_a_redirect_to_the_supplied_host_is_high():
    http = FakeHttp("<p>ok</p>", location="http://zerospecter-canary.invalid/next")
    findings = await HostHeaderCheck(ctx_for(http)).run()
    assert findings
    assert findings[0].severity is Severity.HIGH
    assert "Location" in findings[0].evidence


@pytest.mark.asyncio
async def test_every_host_header_is_tried():
    http = FakeHttp("<p>nothing</p>")
    await HostHeaderCheck(ctx_for(http)).run()
    sent = {name for headers in http.seen for name in headers}
    assert {"Host", "X-Forwarded-Host", "X-Forwarded-For-Host", "X-Host"} <= sent


def test_link_detection_needs_a_url_attribute():
    assert _canary_in_url_attribute('<a href="http://canary.test/">x</a>', "canary.test") is True
    assert _canary_in_url_attribute("<img src='http://canary.test/a.png'>", "canary.test") is True
    assert _canary_in_url_attribute("<p>canary.test</p>", "canary.test") is False
    assert _canary_in_url_attribute("", "canary.test") is False
