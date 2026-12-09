"""Where the scanner is running, and what that costs it.

Two things differ outside a normal desktop Linux: Android through Termux has no
glibc (so binary wheels rarely apply) and usually no Chromium. Neither changes
what the scanner can find over plain HTTP; both change what it can render.

Nothing here probes the network or reads anything private: it looks at the
environment variables Termux itself sets.
"""

from __future__ import annotations

import os
import sys

TERMUX_BROWSER_HELP = (
    "browser features need Chromium: in Termux run "
    "'pkg install x11-repo && pkg install chromium' and start it under termux-x11, "
    "then set ZEROSPECTER_CHROMIUM_PATH to the chromium binary. "
    "Everything except --js-render, --js-explore and --js-probe works without it."
)

DESKTOP_BROWSER_HELP = (
    "browser features need Playwright and its Chromium build: "
    "pip install 'zerospecter[js]' && playwright install chromium"
)


def is_termux() -> bool:
    """True inside Termux (Android), judged from the variables Termux sets."""
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or bool(os.environ.get("TERMUX_VERSION")) or (
        bool(os.environ.get("ANDROID_ROOT")) and sys.platform.startswith("linux")
    )


def browser_help() -> str:
    """The one line to print when the browser is unavailable here."""
    return TERMUX_BROWSER_HELP if is_termux() else DESKTOP_BROWSER_HELP


def chromium_path() -> str:
    """An explicit Chromium binary for the renderer, if the user set one."""
    return os.environ.get("ZEROSPECTER_CHROMIUM_PATH", "").strip()


def describe_host() -> str:
    """Short, report-safe description of the runtime."""
    if is_termux():
        return "Termux (Android)"
    return f"{sys.platform} / Python {sys.version_info.major}.{sys.version_info.minor}"
