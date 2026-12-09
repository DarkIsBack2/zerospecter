"""Command line interface (Typer).

The app exposes a single command so that ``zerospecter <target> -m all`` works
exactly as documented, while still offering informational flags:

    zerospecter example.com -m all
    zerospecter https://example.com -m files,dirs --threads 30
    zerospecter 127.0.0.1:8000 -m vuln --lab-mode --yes --i-have-authorization
    zerospecter --version
    zerospecter --list-checks
    zerospecter --history
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import MAINTAINER, UPSTREAM_GITHUB, UPSTREAM_AUTHOR, __version__
from .config import ensure_dirs, load_settings, write_default_config
from .core.auth import AuthError, AuthProfile, resolve_auth
from .core.login import LoginError
from .core.runtime import ScanOptions
from .core.scope import normalize_target
from .interactive import run_interactive
from .modules import MODULE_LABELS, resolve_modules
from .runner import build_options, execute_scan, report_and_summarise
from .ui.theme import CYAN, MUTED, PURPLE, WHITE, banner_panel, make_console

app = typer.Typer(
    add_completion=False,
    rich_markup_mode="rich",
    help="ZeroSpecter - asynchronous, scope-aware security assessment framework.",
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_AUTHORIZATION = 3


def _print_authorisation_notice(console: Console) -> None:
    console.print(
        Panel(
            Text.assemble(
                ("Authorisation required.\n\n", "bold #ff4d3d"),
                (
                    "Non-interactive scans must pass both --yes and --i-have-authorization.\n"
                    "Only scan systems you own or have explicit written permission to test.\n",
                    WHITE,
                ),
                ("\nExample:\n", MUTED),
                ("  zerospecter example.com -m all --yes --i-have-authorization", CYAN),
            ),
            border_style="#ff4d3d",
            title="Blocked",
        )
    )


def _interactive_consent(console: Console, target: str) -> bool:
    """One-question confirmation when a target is given without the two flags.

    A scan needs consent, not ceremony: typing the target at a terminal is the
    consent, provided the operator confirms it explicitly. Non-interactive runs
    (CI, pipes, cron) still require ``--yes --i-have-authorization`` so nothing
    can scan silently.
    """
    if not sys.stdin.isatty():
        return False
    console.print(
        Panel(
            Text.assemble(
                ("Target  ", MUTED),
                (target, f"bold {WHITE}"),
                ("\n\nScan only systems you own or have written permission to test.", WHITE),
            ),
            border_style=PURPLE,
            title="Authorisation",
        )
    )
    try:
        return bool(
            typer.confirm(
                "Do you own this target or have written permission to test it?",
                default=False,
            )
        )
    except (typer.Abort, EOFError, KeyboardInterrupt):
        return False


def _print_checks(console: Console) -> None:
    from .checks import list_check_metadata

    table = Table(title="Registered checks", border_style=PURPLE, header_style=MUTED)
    table.add_column("name", style=CYAN, no_wrap=True)
    table.add_column("title", ratio=1)
    table.add_column("severity", width=9)
    table.add_column("cwe", width=9)
    table.add_column("type", width=8)
    table.add_column("category", width=14)
    for meta in list_check_metadata():
        table.add_row(
            meta.name,
            meta.title,
            meta.severity.value,
            meta.cwe or "-",
            meta.scan_type,
            meta.category,
        )
    console.print(table)
    console.print(
        f"[{MUTED}]{len(list_check_metadata())} checks; "
        f"source modules (code, deps) run with --source <path>[/]"
    )


def _print_history(console: Console, limit: int = 20) -> None:
    from .config import HistoryStore
    from .ui.summary import print_history

    try:
        with HistoryStore() as store:
            print_history(console, store.list_scans(limit))
    except Exception as exc:  # noqa: BLE001
        console.print(f"[#ff4d3d]history unavailable:[/] {exc}")


def _apply_login_overrides(
    profile: AuthProfile | None,
    url: str | None,
    user_field: str | None,
    pass_field: str | None,
    submit: str | None,
    mode: str | None,
) -> AuthProfile | None:
    """Merge the --login-* flags into the profile's login block.

    Credentials are never CLI flags: they come from the auth file's ``login:``
    block or from ``ZEROSPECTER_LOGIN_USER`` / ``ZEROSPECTER_LOGIN_PASSWORD``.
    """
    if not any((url, user_field, pass_field, submit, mode)):
        return profile
    block = dict(profile.login) if profile is not None and profile.login else {}
    if url:
        block["url"] = url
    if user_field:
        block["username_field"] = user_field
    if pass_field:
        block["password_field"] = pass_field
    if submit:
        block["submit"] = submit
    if mode:
        block["mode"] = mode
    block.setdefault("username", os.environ.get("ZEROSPECTER_LOGIN_USER", ""))
    block.setdefault("password", os.environ.get("ZEROSPECTER_LOGIN_PASSWORD", ""))
    if not block.get("url"):
        raise LoginError("--login-* flags need a login URL (--login-url or 'login.url')")
    if not block.get("username") or not block.get("password"):
        raise LoginError(
            "login needs a username and a password: put them in the auth file's login block "
            "or export ZEROSPECTER_LOGIN_USER / ZEROSPECTER_LOGIN_PASSWORD"
        )
    headers = dict(profile.headers) if profile is not None else {}
    cookies = dict(profile.cookies) if profile is not None else {}
    source = profile.source if profile is not None else "login flags"
    return AuthProfile(headers=headers, cookies=cookies, source=source, login=block)


@app.command(name="zerospecter")
def scan(
    target: str | None = typer.Argument(
        None, help="Domain, host:port or full URL. Omit for the interactive menu."
    ),
    module: str = typer.Option(
        "all", "--module", "-m",
        help="all | infra | files | dirs | tech | vuln | arsenal | code | deps (comma separated).",
    ),
    live: bool = typer.Option(
        False, "--live",
        help="Stream every probe as it lands instead of the summary dashboard.",
    ),
    arsenal_profile: str | None = typer.Option(
        None, "--arsenal-profile", help="stealth | normal - how many payload variants the arsenal runs.",
    ),
    arsenal_sections: str | None = typer.Option(
        None, "--arsenal-sections",
        help="Comma separated arsenal sections (default: all 28), e.g. files,sqli,xss,ssrf.",
    ),
    shell_pack: str | None = typer.Option(
        None, "--shell-pack",
        help="Path to an operator command pack (bash) to run line by line. Opt-in and allowlisted.",
    ),
    js_render: bool = typer.Option(
        False, "--js-render",
        help=(
            "Render crawled pages in headless Chromium (Playwright) so single-page apps are "
            "crawled after JavaScript runs. Needs: pip install 'zerospecter[js]' && playwright install chromium."
        ),
    ),
    js_render_pages: int | None = typer.Option(
        None, "--js-render-pages", min=1, max=25,
        help="How many pages to render (default 5).",
    ),
    js_render_timeout: float | None = typer.Option(
        None, "--js-render-timeout", min=1.0, max=180.0,
        help="Per-page navigation timeout in seconds (default 25).",
    ),
    js_render_wait: float | None = typer.Option(
        None, "--js-render-wait", min=0.0, max=30.0,
        help="Extra settle time after the network goes idle, in seconds (default 1).",
    ),
    js_render_third_party: bool = typer.Option(
        False, "--js-render-third-party",
        help="Let the browser load third-party sub-resources (default: blocked by scope).",
    ),
    js_explore: bool = typer.Option(
        False, "--js-explore",
        help=(
            "After rendering, click non-destructive controls (tabs, buttons, menus) on a fresh "
            "load each time and add what they load to the crawl surface. Implies --js-render."
        ),
    ),
    js_explore_clicks: int | None = typer.Option(
        None, "--js-explore-clicks", min=1, max=20,
        help="Click cap per rendered page (default 5).",
    ),
    js_probe: bool = typer.Option(
        False, "--js-probe",
        help=(
            "Send DOM-XSS payloads at rendered endpoints and check the live DOM for execution "
            "(adds the dom-xss-execution check). Implies --js-render."
        ),
    ),
    js_probe_targets: int | None = typer.Option(
        None, "--js-probe-targets", min=1, max=10,
        help="How many rendered endpoints the DOM probe tries (default 3).",
    ),
    js_probe_typed: bool = typer.Option(
        False, "--js-probe-typed",
        help=(
            "Type an inert marker into the page's text fields and check whether it executes "
            "(adds the dom-xss-typed check). Implies --js-probe."
        ),
    ),
    js_explore_depth: int | None = typer.Option(
        None, "--js-explore-depth", min=1, max=3,
        help="How deep the click chains go, 1-3 (default 1: single clicks).",
    ),
    submit_forms: bool = typer.Option(
        False, "--submit-forms",
        help=(
            "Submit discovered forms with canary values. WRITES TO THE TARGET: needs written "
            "authorization. Destructive forms and fields are always refused."
        ),
    ),
    submit_forms_max: int | None = typer.Option(
        None, "--submit-forms-max", min=1, max=10,
        help="How many forms may be submitted (default 3, one submission per form).",
    ),
    submit_forms_delay: float | None = typer.Option(
        None, "--submit-forms-delay", min=0.0, max=30.0,
        help="Seconds between two form submissions (default 2).",
    ),
    login_url: str | None = typer.Option(
        None, "--login-url", help="Login endpoint for the auth profile's login block.",
    ),
    login_user_field: str | None = typer.Option(
        None, "--login-user-field", help="Name or CSS selector of the username field.",
    ),
    login_pass_field: str | None = typer.Option(
        None, "--login-pass-field", help="Name or CSS selector of the password field.",
    ),
    login_submit: str | None = typer.Option(
        None, "--login-submit", help="CSS selector of the submit control (browser login).",
    ),
    login_mode: str | None = typer.Option(
        None, "--login-mode", help="form | json | browser (default: whatever the profile says).",
    ),
    auth_file: str | None = typer.Option(
        None, "--auth-file",
        help="YAML/JSON credential profile (headers:, cookies:, cookie:) for authenticated scans.",
    ),
    header: list[str] | None = typer.Option(
        None, "--header",
        help="Extra request header as 'Name: value', repeatable. Applied to HTTP and the browser.",
    ),
    cookie: str | None = typer.Option(
        None, "--cookie", help="Cookie string for authenticated scans, e.g. 'session=abc; csrf=def'.",
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", "--output-dir",
        help="Root directory for scan folders (default: shared storage on Termux, "
             "~/.zerospecter/reports elsewhere). Each run gets its own folder inside it.",
    ),
    config: str | None = typer.Option(None, "--config", help="Path to an alternative config.yaml."),
    wordlist: str | None = typer.Option(None, "--wordlist", help="External wordlist for directory discovery."),
    wordlist_tier: str | None = typer.Option(None, "--wordlist-tier", help="small | medium | large."),
    threads: int | None = typer.Option(None, "--threads", min=1, max=200, help="Concurrency."),
    timeout: float | None = typer.Option(None, "--timeout", min=0.5, max=120, help="Per-request timeout in seconds."),
    templates_dir: list[str] = typer.Option(
        [], "--templates-dir",
        help="Directory of extra YAML check templates (repeatable). Shipped templates always load.",
    ),
    connect_timeout: float | None = typer.Option(
        None, "--connect-timeout", min=1.0, max=60,
        help="Seconds allowed for the TCP/TLS connect. Raise it on a slow mobile link (default 5).",
    ),
    rate: float | None = typer.Option(None, "--rate", min=0.5, max=500, help="Global requests per second."),
    depth: int | None = typer.Option(None, "--depth", min=0, max=5, help="Directory recursion depth."),
    ports: str | None = typer.Option(None, "--ports", help="Port profile or list: top100 | web | 22,80,443 | 1-1024."),
    extensions: str | None = typer.Option(None, "--extensions", help="Comma separated extensions to probe."),
    checks: str | None = typer.Option(None, "--checks", help="Comma separated web check names (default: all)."),
    source: str | None = typer.Option(
        None, "--source", help="Local project tree for the code (SAST) and deps (SCA) modules."
    ),
    active_forms: bool = typer.Option(
        False, "--active-forms",
        help="Enable checks that write to the target (stored reflection, mass assignment).",
    ),
    blind_delay: float | None = typer.Option(
        None, "--blind-delay", min=1.0, max=10.0, help="Sleep used by time-based probes (default 2s)."
    ),
    max_blind_params: int | None = typer.Option(
        None, "--max-blind-params", min=1, max=10, help="How many parameters time-based probes try."
    ),
    osint: bool = typer.Option(
        False, "--osint",
        help="Let origin discovery compare fingerprints by requesting candidate addresses.",
    ),
    print_report: bool = typer.Option(
        False, "--print-report", help="Print every finding, grouped by severity, after the scan."
    ),
    formats: str | None = typer.Option(None, "--formats", help="json,html,csv,sarif (comma separated)."),
    resume: bool = typer.Option(False, "--resume", help="Skip modules already completed for this target."),
    json_stream: bool = typer.Option(False, "--json-stream", help="Write findings as JSON lines while scanning."),
    no_ui: bool = typer.Option(False, "--no-ui", help="Disable the live dashboard."),
    no_open: bool = typer.Option(
        False, "--no-open",
        help="Do not open the HTML report in a browser when the scan finishes.",
    ),
    no_color: bool = typer.Option(False, "--no-color", help="Disable colour output."),
    ascii_only: bool = typer.Option(False, "--ascii", help="ASCII-only decorations."),
    include_subdomains: bool = typer.Option(False, "--include-subdomains", help="Allow subdomains of the target."),
    lab_mode: bool = typer.Option(False, "--lab-mode", help="Permit loopback/private targets (isolated testing)."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing report files."),
    yes: bool = typer.Option(False, "--yes", help="Confirm non-interactively."),
    authorisation: bool = typer.Option(False, "--i-have-authorization", help="Confirm written authorisation."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose logging."),
    version: bool = typer.Option(False, "--version", help="Print the version and exit."),
    list_checks: bool = typer.Option(False, "--list-checks", help="List registered web checks and exit."),
    history: bool = typer.Option(False, "--history", help="Show recorded scans and exit."),
) -> None:
    """ZeroSpecter - asynchronous, scope-aware security assessment framework.

    Runs an assessment against TARGET, or opens the interactive menu when no
    target is given. Non-interactive scans require --yes and
    --i-have-authorization.
    """
    settings = load_settings(Path(config).expanduser() if config else None)
    console = make_console(no_color or settings.ui.no_color, ascii_only or settings.ui.ascii_only)

    if version:
        console.print(f"ZeroSpecter {__version__}")
        console.print(f"maintainer  {MAINTAINER}", style=MUTED)
        console.print(
            f"based on ZeroSpecter by {UPSTREAM_AUTHOR}  ·  {UPSTREAM_GITHUB}", style=MUTED
        )
        raise typer.Exit(EXIT_OK)
    if list_checks:
        _print_checks(console)
        raise typer.Exit(EXIT_OK)
    if history:
        _print_history(console)
        raise typer.Exit(EXIT_OK)

    if target is None:
        ensure_dirs()
        write_default_config()
        raise typer.Exit(run_interactive(console, settings))

    try:
        normalised = normalize_target(target)
    except ValueError as exc:
        console.print(f"[#ff4d3d]invalid target:[/] {exc}")
        raise typer.Exit(EXIT_USAGE) from exc

    try:
        modules = resolve_modules(module)
    except ValueError as exc:
        console.print(f"[#ff4d3d]invalid module:[/] {exc}")
        raise typer.Exit(EXIT_USAGE) from exc

    # Interactive runs answer one question instead of passing two flags.
    if not (yes and authorisation) and not _interactive_consent(console, normalised):
        _print_authorisation_notice(console)
        raise typer.Exit(EXIT_NO_AUTHORIZATION)

    if verbose:
        from .config import setup_logging

        setup_logging(verbose=True, quiet=True)

    ensure_dirs()
    write_default_config()

    overrides: dict[str, object] = {
        "modules": modules,
        "wordlist": wordlist,
        "wordlist_tier": wordlist_tier,
        "threads": threads,
        "timeout": timeout,
        "connect_timeout": connect_timeout,
        "templates_dirs": list(templates_dir) or None,
        "rate": rate,
        "depth": depth,
        "ports": ports,
        "include_subdomains": include_subdomains or None,
        "lab_mode": lab_mode or None,
        "force": force or None,
        "user_agent": settings.user_agent,
    }
    if output:
        overrides["output_dir"] = str(Path(output).expanduser())
    if extensions:
        overrides["extensions"] = [item.strip() for item in extensions.split(",") if item.strip()]
    if checks:
        overrides["checks"] = [item.strip() for item in checks.split(",") if item.strip()]
    if source:
        overrides["source_path"] = str(Path(source).expanduser().resolve())
    if active_forms:
        overrides["active_forms"] = True
    if blind_delay is not None:
        overrides["blind_delay"] = blind_delay
    if max_blind_params is not None:
        overrides["max_blind_params"] = max_blind_params
    if osint:
        overrides["osint"] = True
    if live:
        overrides["live_stream"] = True
    if no_open:
        overrides["open_report"] = False
    if arsenal_profile:
        overrides["arsenal_profile"] = arsenal_profile
    if arsenal_sections:
        overrides["arsenal_sections"] = [
            item.strip().lower() for item in arsenal_sections.split(",") if item.strip()
        ]
    if shell_pack:
        overrides["shell_pack"] = str(Path(shell_pack).expanduser())
    if js_render:
        overrides["js_render"] = True
    if js_render_pages is not None:
        overrides["js_render_pages"] = js_render_pages
    if js_render_timeout is not None:
        overrides["js_render_timeout"] = js_render_timeout
    if js_render_wait is not None:
        overrides["js_render_wait"] = js_render_wait
    if js_render_third_party:
        overrides["js_render_third_party"] = True
    if js_explore:
        overrides["js_explore"] = True
        overrides["js_render"] = True
    if js_explore_clicks is not None:
        overrides["js_explore_clicks"] = js_explore_clicks
    if js_probe:
        overrides["js_probe"] = True
        overrides["js_render"] = True
    if js_probe_targets is not None:
        overrides["js_probe_targets"] = js_probe_targets
    if js_probe_typed:
        overrides["js_probe_typed"] = True
        overrides["js_probe"] = True
        overrides["js_render"] = True
    if js_explore_depth is not None:
        overrides["js_explore_depth"] = js_explore_depth
        overrides["js_explore"] = True
        overrides["js_render"] = True
    if submit_forms:
        overrides["submit_forms"] = True
    if submit_forms_max is not None:
        overrides["submit_forms_max"] = submit_forms_max
    if submit_forms_delay is not None:
        overrides["submit_forms_delay"] = submit_forms_delay
    if formats:
        overrides["formats"] = [item.strip().lower() for item in formats.split(",") if item.strip()]
    if resume:
        overrides["resume"] = True
    if json_stream:
        overrides["json_stream"] = True

    if overrides.get("submit_forms") and not authorisation:
        console.print(
            "[#ff4d3d]--submit-forms writes to the target:[/] pass --i-have-authorization "
            "only when you hold written permission for this target."
        )
        raise typer.Exit(EXIT_USAGE)

    try:
        profile = resolve_auth(auth_file, header, cookie)
        profile = _apply_login_overrides(
            profile, login_url, login_user_field, login_pass_field, login_submit, login_mode
        )
    except (AuthError, LoginError) as exc:
        console.print(f"[#ff4d3d]auth:[/] {exc}")
        raise typer.Exit(EXIT_USAGE) from exc

    options: ScanOptions = build_options(settings, **overrides)
    if profile is not None:
        options.auth = profile
        options.auth_source = profile.describe()

    if not no_ui:
        console.print(banner_panel(ascii_only or settings.ui.ascii_only))

    plan = Text()
    plan.append("target   ", style=MUTED)
    plan.append(normalised, style=f"bold {WHITE}")
    plan.append("\nmodules  ", style=MUTED)
    plan.append(", ".join(MODULE_LABELS[name] for name in modules), style=CYAN)
    if source:
        plan.append("\nsource   ", style=MUTED)
        plan.append(str(Path(source).expanduser()), style=WHITE)
    if "arsenal" in modules:
        from .arsenal.catalog import PROBE_COUNT, SECTION_ORDER

        plan.append("\narsenal  ", style=MUTED)
        plan.append(f"{PROBE_COUNT} probes / {len(SECTION_ORDER)} sections", style=CYAN)
    if options.js_render:
        plan.append("\nrender   ", style=MUTED)
        plan.append(
            f"headless Chromium, {options.js_render_pages} page(s), "
            f"{options.js_render_timeout:.0f}s/page",
            style=CYAN,
        )
    if options.js_render:
        from .core.platform import browser_help
        from .recon.render import playwright_installed

        if not playwright_installed():
            plan.append("\nbrowser  ", style=MUTED)
            plan.append(browser_help(), style=f"bold {WHITE}")
    if options.js_explore:
        plan.append("\nclicks   ", style=MUTED)
        plan.append(
            f"up to {options.js_explore_clicks} non-destructive control(s) per page, "
            f"depth {options.js_explore_depth}",
            style=CYAN,
        )
    if options.js_probe:
        plan.append("\nprobe    ", style=MUTED)
        plan.append(f"DOM execution probe on {options.js_probe_targets} endpoint(s)", style=CYAN)
    if options.js_probe_typed:
        plan.append("\ntyped    ", style=MUTED)
        plan.append(
            "marker typed into text fields"
            + (", forms may be submitted" if options.submit_forms else ", no submission"),
            style=CYAN,
        )
    if options.submit_forms:
        plan.append("\nforms    ", style=MUTED)
        plan.append(
            f"up to {options.submit_forms_max} canary submission(s), "
            f"{options.submit_forms_delay:.0f}s apart, destructive forms refused",
            style=f"bold {WHITE}",
        )
    if options.auth_source:
        plan.append("\nsession  ", style=MUTED)
        plan.append(options.auth_source, style=CYAN)
    if getattr(options, "login", None) is not None:
        plan.append("\nlogin    ", style=MUTED)
        plan.append(options.login.describe(), style=CYAN)
    plan.append("\nlimits   ", style=MUTED)
    plan.append(
        f"{options.threads} threads, {options.rate}/s, {options.timeout}s timeout, depth {options.depth}",
        WHITE,
    )
    console.print(Panel(plan, border_style=PURPLE, title="Scan plan"))

    try:
        result = asyncio.run(
            execute_scan(console, normalised, options, modules=modules, show_dashboard=not no_ui)
        )
    except KeyboardInterrupt:
        console.print(Text("Cancelled.", style="#ff7a45"))
        raise typer.Exit(130) from None

    report_and_summarise(
        console,
        result,
        print_report=print_report,
        open_report=options.open_report and not no_ui,
    )
    raise typer.Exit(EXIT_OK if result.report is not None else EXIT_ERROR)


main = app


if __name__ == "__main__":  # pragma: no cover
    app()
