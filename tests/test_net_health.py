"""Network-path hardening: TLS store discovery, Happy Eyeballs, timeout detail."""

from __future__ import annotations

import ssl

import pytest

from zerospecter.core import platform as plat
from zerospecter.core.net import HttpConfig


def test_ca_bundle_finds_a_real_file_or_says_nothing():
    bundle = plat.ca_bundle()
    if bundle:
        import os

        assert os.path.isfile(bundle)


def test_ssl_context_verifies_certificates():
    context = plat.build_ssl_context()
    assert isinstance(context, ssl.SSLContext)
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_termux_bundle_path_is_considered(monkeypatch, tmp_path):
    bundle = tmp_path / "cert.pem"
    bundle.write_text("dummy")
    monkeypatch.setenv("PREFIX", str(tmp_path))
    monkeypatch.setattr(plat, "ca_bundle", plat.ca_bundle)
    # the Termux location is $PREFIX/etc/tls/cert.pem
    (tmp_path / "etc" / "tls").mkdir(parents=True)
    (tmp_path / "etc" / "tls" / "cert.pem").write_text("dummy")
    import sys, types

    monkeypatch.setitem(
        sys.modules, "certifi", types.SimpleNamespace(where=lambda: str(tmp_path / "missing.pem"))
    )
    assert plat.ca_bundle() == str(tmp_path / "etc" / "tls" / "cert.pem")


def test_connect_timeout_is_configurable():
    assert HttpConfig().connect_timeout == 5.0
    assert HttpConfig(connect_timeout=20.0).connect_timeout == 20.0


@pytest.mark.asyncio
async def test_connector_uses_happy_eyeballs(monkeypatch):
    """The phone bug: a dead IPv6 route must not swallow every request."""
    import aiohttp

    captured: dict[str, object] = {}
    original = aiohttp.TCPConnector

    def spy(**kwargs):
        captured.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(aiohttp, "TCPConnector", spy)

    from zerospecter.core.net import AsyncHttpClient, RateLimiter
    from zerospecter.core.scope import Scope

    scope = Scope.for_target("http://127.0.0.1:8100", lab_mode=True)
    client = AsyncHttpClient(scope, RateLimiter(50), HttpConfig())
    await client.start()
    try:
        assert captured.get("happy_eyeballs_delay") == 0.25
        assert captured.get("interleave") == 1
        assert isinstance(captured.get("ssl"), ssl.SSLContext)
    finally:
        await client.close()
