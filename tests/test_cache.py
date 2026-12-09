"""The per-run response cache: fewer requests, never a wrong answer."""

from __future__ import annotations

import pytest

from zerospecter.core.net import AsyncHttpClient, HttpConfig, HttpResult, RateLimiter, ResponseCache
from zerospecter.core.scope import Scope
from zerospecter.core.state import ScanState


def make_client() -> tuple[AsyncHttpClient, ScanState, dict]:
    scope = Scope.for_target("http://127.0.0.1:9", lab_mode=True)
    state = ScanState("http://127.0.0.1:9/")
    client = AsyncHttpClient(scope, RateLimiter(1000), HttpConfig(retries=0), state)
    calls = {"n": 0}

    async def fake(method, url, headers, data, max_body):
        calls["n"] += 1
        return HttpResult(url=url, status=200, body=f"body {calls['n']}", headers={})

    client._attempt = fake  # type: ignore[assignment]
    return client, state, calls


def test_key_ignores_parameter_order_and_host_case():
    a = ResponseCache.key("GET", "https://Example.test/a?b=2&a=1", None, 0)
    b = ResponseCache.key("get", "https://example.test/a?a=1&b=2", None, 0)
    assert a == b


def test_key_separates_methods_and_bodies():
    assert ResponseCache.key("GET", "https://e.test/a", None, 0) != ResponseCache.key(
        "POST", "https://e.test/a", None, 0
    )
    assert ResponseCache.key("POST", "https://e.test/a", "x=1", 0) != ResponseCache.key(
        "POST", "https://e.test/a", "x=2", 0
    )


def test_key_separates_header_variants():
    plain = ResponseCache.key("GET", "https://e.test/", None, 0)
    origin = ResponseCache.key("GET", "https://e.test/", None, 0, {"Origin": "https://x.test"})
    host = ResponseCache.key("GET", "https://e.test/", None, 0, {"X-Forwarded-Host": "x.test"})
    assert len({plain, origin, host}) == 3


@pytest.mark.asyncio
async def test_the_same_get_is_fetched_once():
    client, state, calls = make_client()
    first = await client.request("GET", "http://127.0.0.1:9/a")
    second = await client.request("GET", "http://127.0.0.1:9/a")
    assert calls["n"] == 1
    assert first.body == second.body
    assert state.stats.cached == 1


@pytest.mark.asyncio
async def test_parameter_order_hits_the_same_cache_entry():
    client, _, calls = make_client()
    await client.request("GET", "http://127.0.0.1:9/a?b=2&a=1")
    await client.request("GET", "http://127.0.0.1:9/a?a=1&b=2")
    assert calls["n"] == 1


@pytest.mark.asyncio
async def test_a_different_origin_header_is_a_different_request():
    client, _, calls = make_client()
    await client.request("GET", "http://127.0.0.1:9/a")
    await client.request("GET", "http://127.0.0.1:9/a", headers={"Origin": "https://evil.test"})
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_post_is_never_cached():
    client, _, calls = make_client()
    await client.request("POST", "http://127.0.0.1:9/a", data="x=1")
    await client.request("POST", "http://127.0.0.1:9/a", data="x=1")
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_login_invalidates_the_cache():
    client, _, calls = make_client()
    await client.request("GET", "http://127.0.0.1:9/a")
    client.set_default_headers({"Cookie": "session=abc"})
    await client.request("GET", "http://127.0.0.1:9/a")
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_errors_are_not_cached():
    client, state, _ = make_client()

    async def failing(method, url, headers, data, max_body):
        return HttpResult(url=url, error="timeout: Connection timeout", error_kind="timeout")

    client._attempt = failing  # type: ignore[assignment]
    await client.request("GET", "http://127.0.0.1:9/a")
    await client.request("GET", "http://127.0.0.1:9/a")
    assert state.stats.errors == 2


def test_cache_has_a_size_ceiling():
    cache = ResponseCache(max_entries=2)
    for index in range(5):
        cache.put(f"k{index}", HttpResult(url="http://x/", status=200, body="x"))
    assert len(cache._store) <= 2
