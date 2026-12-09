"""Runtime platform detection and the browser-missing message."""

from __future__ import annotations

import pytest

from zerospecter.core import platform as plat


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("PREFIX", "TERMUX_VERSION", "ANDROID_ROOT", "ZEROSPECTER_CHROMIUM_PATH"):
        monkeypatch.delenv(name, raising=False)


def test_plain_desktop_is_not_termux():
    assert plat.is_termux() is False
    assert "Termux" not in plat.browser_help()
    assert "playwright install chromium" in plat.browser_help()


def test_termux_prefix_is_detected(monkeypatch):
    monkeypatch.setenv("PREFIX", "/data/data/com.termux/files/usr")
    assert plat.is_termux() is True
    assert "termux-x11" in plat.browser_help()
    assert plat.describe_host() == "Termux (Android)"


def test_termux_version_variable_is_detected(monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.0")
    assert plat.is_termux() is True


def test_unrelated_prefix_is_not_termux(monkeypatch):
    monkeypatch.setenv("PREFIX", "/usr/local")
    assert plat.is_termux() is False


def test_chromium_path_is_read_and_stripped(monkeypatch):
    monkeypatch.setenv("ZEROSPECTER_CHROMIUM_PATH", "  /usr/bin/chromium  ")
    assert plat.chromium_path() == "/usr/bin/chromium"


def test_chromium_path_defaults_to_empty():
    assert plat.chromium_path() == ""


def test_termux_help_names_the_browser_flags(monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.0")
    help_text = plat.browser_help()
    assert "--js-render" in help_text
    assert "--js-probe" in help_text
