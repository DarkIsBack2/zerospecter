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


def ca_bundle() -> str:
    """The best certificate store on this host, or "" for OpenSSL's defaults.

    Termux keeps its bundle at $PREFIX/etc/tls/cert.pem, which OpenSSL does not
    look at when the interpreter was built without it, so a phone can end up with
    no trust anchors at all. certifi wins when it is installed because it is
    always a real file we can read.
    """
    candidates: list[str] = []
    try:
        import certifi  # noqa: PLC0415 - optional, never a hard dependency

        candidates.append(certifi.where())
    except Exception:  # noqa: BLE001 - absent or broken certifi is not fatal
        pass
    prefix = os.environ.get("PREFIX", "")
    if prefix:
        candidates.append(os.path.join(prefix, "etc", "tls", "cert.pem"))
    candidates.extend(
        [
            "/data/data/com.termux/files/usr/etc/tls/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
    )
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return ""


def build_ssl_context():
    """A verifying TLS context that works on Android as well as on a desktop."""
    import ssl  # noqa: PLC0415 - only needed once the client starts

    bundle = ca_bundle()
    context = ssl.create_default_context(cafile=bundle or None)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):  # pragma: no cover - ancient OpenSSL
        pass
    return context


def default_threads() -> int:
    """Requests in flight by default. A phone is not a workstation."""
    return 4 if is_termux() else 20


def per_host_limit() -> int:
    """Ceiling on concurrent requests to one host.

    Public demo sites and mobile links both punish parallelism, and a phone has
    one radio: keep the per-host cap low there.
    """
    return 6 if is_termux() else 30
