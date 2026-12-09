"""Retries, adaptive concurrency and the three-way delivery accounting."""

from __future__ import annotations

import asyncio

import pytest

from zerospecter.core.net import AdaptiveGate, AsyncHttpClient, HttpConfig, HttpResult, RateLimiter
from zerospecter.core.scope import Scope
from zerospecter.core.state import ScanState
from zerospecter.core.models import ScanReport, ScanStats, Severity
from zerospecter.ui.summary import _delivery_line


def make_client(retries: int = 2) -> tuple[AsyncHttpClient, ScanState]:
    scope = Scope.for_target("http://127.0.0.1:9", lab_mode=True)
    state = ScanState("http://127.0.0.1:9/")
    client = AsyncHttpClient(
        scope, RateLimiter(1000), HttpConfig(retries=retries, retry_backoff=0.001), state
    )
    return client, state


def stub(client: AsyncHttpClient, outcomes: list[HttpResult]) -> dict[str, int]:
    """Replace the single attempt with a scripted sequence."""
    calls = {"n": 0}

    async def fake(method, url, headers, data, max_body):
        index = min(calls["n"], len(outcomes) - 1)
        calls["n"] += 1
        return outcomes[index].model_copy(deep=True)

    client._attempt = fake  # type: ignore[assignment]
    return calls


def timeout_result() -> HttpResult:
    return HttpResult(url="http://127.0.0.1:9/", error="timeout: Connection timeout", error_kind="timeout")


def ok_result() -> HttpResult:
    return HttpResult(url="http://127.0.0.1:9/", status=200, body="ok")


@pytest.mark.asyncio
async def test_transient_failure_is_retried_then_counted_once():
    client, state = make_client(retries=2)
    calls = stub(client, [timeout_result()])
    result = await client.request("GET", "http://127.0.0.1:9/")
    assert calls["n"] == 3  # first attempt + two retries
    assert result.error_kind == "timeout"
    assert state.stats.requests == 1  # one request, not three
    assert state.stats.errors == 1
    assert state.stats.timeouts == 1
    assert state.stats.retries == 2


@pytest.mark.asyncio
async def test_success_after_retry_is_not_an_error():
    client, state = make_client(retries=2)
    stub(client, [timeout_result(), timeout_result(), ok_result()])
    result = await client.request("GET", "http://127.0.0.1:9/")
    assert result.status == 200
    assert state.stats.errors == 0
    assert state.stats.timeouts == 0
    assert state.stats.retries == 2
    assert state.stats.requests == 1


@pytest.mark.asyncio
async def test_4xx_is_refused_not_dropped():
    client, state = make_client()
    stub(client, [HttpResult(url="http://127.0.0.1:9/", status=404)])
    await client.request("GET", "http://127.0.0.1:9/")
    assert state.stats.refused == 1
    assert state.stats.errors == 0


@pytest.mark.asyncio
async def test_5xx_is_retried_and_lands_in_refused_when_exhausted():
    client, state = make_client(retries=1)
    calls = stub(client, [HttpResult(url="http://127.0.0.1:9/", status=503)])
    await client.request("GET", "http://127.0.0.1:9/")
    assert calls["n"] == 2
    assert state.stats.refused == 1
    assert state.stats.errors == 0


@pytest.mark.asyncio
async def test_backoff_grows_between_attempts(monkeypatch):
    client, _ = make_client(retries=3)
    stub(client, [timeout_result()])
    delays: list[float] = []

    async def fake_sleep(seconds):
        delays.append(seconds)

    client.cancel.sleep = fake_sleep  # type: ignore[assignment]
    await client.request("GET", "http://127.0.0.1:9/")
    assert len(delays) == 3
    assert delays[0] < delays[2]  # exponential
    assert all(0 < d <= 8.0 for d in delays)


@pytest.mark.asyncio
async def test_clustered_timeouts_lower_concurrency_and_say_so():
    client, _ = make_client(retries=0)
    stub(client, [timeout_result()])
    for _ in range(4):
        await client.request("GET", "http://127.0.0.1:9/")
    assert client.gate.limit < client.gate.base
    assert client.adaptations
    assert "concurrency lowered" in client.adaptations[0]


def test_gate_shrinks_then_recovers_slowly():
    gate = AdaptiveGate(8)
    assert gate.limit == 8
    assert gate.minimum == 2  # never walks down to a single request
    for _ in range(3):
        assert gate.record_failure() is False
    assert gate.record_failure() is True
    assert gate.limit == 4
    for _ in range(12):
        gate.record_success()
    assert gate.limit == 5


def test_gate_does_not_collapse_in_one_burst(monkeypatch):
    gate = AdaptiveGate(20)
    clock = {"t": 100.0}
    monkeypatch.setattr("zerospecter.core.net.time.monotonic", lambda: clock["t"])
    for _ in range(40):
        gate.record_failure()
    assert gate.limit == 10  # one reduction, then the cooldown holds
    assert gate.shrinks == 1
    clock["t"] += 9.0
    for _ in range(4):
        gate.record_failure()
    assert gate.limit == 5


def test_gate_stops_at_its_floor(monkeypatch):
    gate = AdaptiveGate(20)
    clock = {"t": 0.0}
    monkeypatch.setattr("zerospecter.core.net.time.monotonic", lambda: clock["t"])
    for _ in range(60):
        clock["t"] += 9.0
        for _ in range(4):
            gate.record_failure()
    assert gate.limit >= gate.minimum
    assert gate.shrinks <= gate.MAX_SHRINKS


@pytest.mark.asyncio
async def test_gate_never_exceeds_its_limit():
    gate = AdaptiveGate(2, minimum=1)
    active = {"now": 0, "peak": 0}

    async def worker():
        async with gate:
            active["now"] += 1
            active["peak"] = max(active["peak"], active["now"])
            await asyncio.sleep(0.01)
            active["now"] -= 1

    await asyncio.gather(*(worker() for _ in range(8)))
    assert active["peak"] <= 2


def test_delivery_line_reads_zero_when_nothing_was_dropped():
    report = ScanReport(target="https://example.test", completed=True)
    report.stats = ScanStats(requests=954, refused=812, errors=0, retries=6)
    text = _delivery_line(report).plain
    assert "954 requests" in text
    assert "812" in text
    assert "0" in text
    assert "nothing lost" in text


def test_delivery_line_flags_dropped_requests():
    report = ScanReport(target="https://example.test", completed=True)
    report.stats = ScanStats(requests=10, refused=2, errors=3, retries=4)
    text = _delivery_line(report).plain
    assert "3" in text
    assert "after retries" in text
