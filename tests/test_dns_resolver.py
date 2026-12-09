"""Resolver construction on hosts with no /etc/resolv.conf (Android/Termux)."""

from __future__ import annotations

import subprocess

import pytest

from zerospecter.recon import dns as dns_mod


def test_discover_nameservers_falls_back_to_public(monkeypatch):
    monkeypatch.delenv("ZEROSPECTER_DNS", raising=False)

    def boom(*args, **kwargs):
        raise OSError("no such file")

    monkeypatch.setattr(dns_mod.Path, "read_text", boom)
    monkeypatch.setattr(subprocess, "run", boom)
    assert dns_mod.discover_nameservers() == ["1.1.1.1", "8.8.8.8"]


def test_discover_nameservers_prefers_android_properties(monkeypatch):
    monkeypatch.delenv("ZEROSPECTER_DNS", raising=False)
    monkeypatch.setattr(dns_mod.Path, "read_text", lambda *a, **k: (_ for _ in ()).throw(OSError()))

    class Done:
        def __init__(self, out):
            self.stdout = out

    def fake_run(argv, **kwargs):
        return Done("10.20.30.40\n" if argv[-1] == "net.dns1" else "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert dns_mod.discover_nameservers() == ["10.20.30.40"]


def test_build_resolver_survives_a_missing_resolv_conf(monkeypatch):
    import dns.asyncresolver

    seen: dict[str, object] = {}

    class Stub:
        nameservers: list[str] = []
        timeout = 0.0
        lifetime = 0.0

    class NoResolverConfiguration(Exception):
        pass

    def fake_resolver(*args, **kwargs):
        if kwargs.get("configure") is False:
            seen["configured_manually"] = True
            return Stub()
        raise NoResolverConfiguration("cannot open /etc/resolv.conf")

    monkeypatch.setattr(dns.asyncresolver, "Resolver", fake_resolver)
    monkeypatch.setattr(dns_mod, "discover_nameservers", lambda: ["9.9.9.9"])
    resolver = dns_mod.build_resolver(3.0)
    assert seen.get("configured_manually") is True
    assert resolver.timeout == 3.0


def test_build_resolver_reports_when_there_is_no_resolver_at_all(monkeypatch):
    import dns.asyncresolver

    def fake_resolver(*args, **kwargs):
        raise RuntimeError("cannot open /etc/resolv.conf")

    monkeypatch.setattr(dns.asyncresolver, "Resolver", fake_resolver)
    monkeypatch.setattr(dns_mod, "discover_nameservers", lambda: [])
    with pytest.raises(dns_mod.DnsUnavailable):
        dns_mod.build_resolver()
