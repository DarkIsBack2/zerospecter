"""Module 4 - Web security assessment.

Runs the registered checks against the target. Every check is independent and
registered through the plugin registry, so the module only orchestrates.
"""

from __future__ import annotations

from ..checks import CheckContext, build_checks, load_checks, load_failures
from ..core.auth import AuthProfile
from ..core.events import EventType
from ..core.models import Interaction, Observation, Severity
from ..core.scope import join_url
from ..recon.crawl import Parameter, dedupe_parameters, extract_query_params
from ..recon.forms import plan_submissions, submit_forms
from ..recon.surface import build_surface, open_dom_prober
from ..recon.tech import TechFingerprinter
from .base import BaseModule, ModuleOutcome


class WebSecurityModule(BaseModule):
    name = "vuln"
    title = "Web Security Assessment"
    description = "Modular, low-impact web checks with per-finding remediation."

    async def run(self, ctx) -> ModuleOutcome:
        outcome = self.new_outcome(ctx)
        await self._browser_login(ctx)

        ctx.state.set_stage("crawl")
        await ctx.emit(EventType.STAGE, "Web assessment: crawling and parameter discovery")

        crawl = ctx.crawl_result
        if crawl is None:
            crawl = await build_surface(ctx, max_pages=5, max_scripts=5)
            ctx.crawl_result = crawl

        params: list[Parameter] = list(extract_query_params(ctx.base_url))
        for form in crawl.forms:
            action = form.action or "/"
            action_url = action if action.startswith("http") else join_url(ctx.base_url, action)
            for field in form.fields:
                params.append(Parameter(name=field, value="", source="form", url=action_url))
        for link in crawl.links[:40]:
            params.extend(extract_query_params(link))
        ctx.params = dedupe_parameters(params)

        baseline = await ctx.http.get(ctx.base_url, allow_redirects=True)
        ctx.baseline_body = baseline.body or ""
        if not ctx.tech_matches and not baseline.error:
            ctx.tech_matches = TechFingerprinter.from_data().analyse(
                baseline.headers, baseline.body, server=baseline.header("server")
            )

        outcome.observe(
            Observation(
                kind="crawl",
                target=ctx.base_url,
                label="pages",
                status="crawled",
                detail=(
                    f"{len(crawl.pages)} page(s), {len(crawl.scripts)} script(s), "
                    f"{len(crawl.forms)} form(s), {len(ctx.params)} parameter(s)"
                ),
                metadata={"module": self.name},
            )
        )

        self._record_click_chains(ctx)
        if ctx.options.submit_forms:
            await self._submit_forms(ctx, crawl, outcome)

        check_ctx = CheckContext(
            http=ctx.http,
            base_url=ctx.base_url,
            state=ctx.state,
            crawl=crawl,
            params=ctx.params,
            tech=ctx.tech_matches,
            tls=ctx.tls_info,
            soft404=ctx.soft404,
            cancel=ctx.cancel,
            baseline_body=ctx.baseline_body,
            blind_delay=ctx.options.blind_delay,
            max_blind_params=ctx.options.max_blind_params,
            active_forms=ctx.options.active_forms,
            concurrency=ctx.options.threads,
            extra={"template_dirs": list(ctx.options.templates_dirs)},
        )

        registry = load_checks()
        for module_name, reason in load_failures().items():
            ctx.note(f"Check module '{module_name}' was skipped: {reason}")
        selected = ctx.options.checks or None
        if selected:
            unknown = [name for name in selected if name not in registry]
            if unknown:
                ctx.note(f"Unknown check name(s) ignored: {', '.join(unknown)}")
        checks = build_checks(check_ctx, names=selected)
        if not checks:
            outcome.notes.append("No checks were selected.")
            return outcome

        needs_prober = ctx.options.js_probe or ctx.options.js_probe_typed
        prober = await open_dom_prober(ctx) if needs_prober else None
        check_ctx.dom_probe = prober
        check_ctx.extra["js_probe_targets"] = ctx.options.js_probe_targets
        check_ctx.extra["typed_probe"] = bool(ctx.options.js_probe_typed)
        check_ctx.extra["allow_submit"] = bool(ctx.options.submit_forms)

        ctx.add_total(len(checks))
        ctx.state.set_stage("checks")
        await ctx.emit(EventType.OPERATION, f"Running {len(checks)} web security checks")

        try:
            for check in checks:
                if ctx.cancel.is_cancelled:
                    break
                ctx.state.set_operation(f"check: {check.meta.name}")
                await ctx.emit(
                    EventType.OPERATION,
                    f"Running check {check.meta.name} ({check.meta.title})",
                    {"check": check.meta.name},
                )
                try:
                    findings = await check.run()
                except Exception as exc:
                    outcome.notes.append(
                        f"Check {check.meta.name} failed: {type(exc).__name__}: {exc}"
                    )
                    ctx.progress(failed=True)
                    continue
                for finding in findings:
                    outcome.add(finding)
                ctx.progress()
        finally:
            if prober is not None:
                await prober.close()

        outcome.notes.append(
            f"{len(checks)} checks executed, {len(outcome.findings)} finding(s)."
        )
        if outcome.findings:
            worst = min(outcome.findings, key=lambda f: f.severity.rank).severity
            outcome.observe(
                Observation(
                    kind="summary",
                    target=ctx.base_url,
                    label="highest severity",
                    status=worst.value,
                    detail=f"{len(outcome.findings)} finding(s) from {len(checks)} checks",
                    severity=Severity(worst),
                    metadata={"module": self.name},
                )
            )
        return outcome

    # ---------------------------------------------------------- interactions
    async def _browser_login(self, ctx) -> None:
        """Fill a JavaScript-built login form once, then share the session."""
        config = getattr(ctx.options, "login", None)
        if config is None or getattr(config, "mode", "") != "browser":
            return
        renderer = await open_dom_prober(ctx)
        if renderer is None:
            ctx.note("Login: browser login needs Playwright; the scan continues without it")
            return
        try:
            result = await renderer.login(config, ctx.base_url)
            cookies = await renderer.cookies()
        finally:
            await renderer.close()
        ctx.options.login_result = result
        ctx.interactions.append(
            Interaction(
                kind="login",
                url=result.url,
                method="BROWSER",
                detail=result.describe(),
                status=result.status,
                error=result.error,
            )
        )
        ctx.note(f"Login: {result.describe()}")
        if result.ok and cookies:
            ctx.http.set_cookies(ctx.base_url, cookies)
            profile = ctx.options.auth or AuthProfile()
            profile = profile.with_cookies(cookies, source=profile.source or "browser login")
            ctx.options.auth = profile
            ctx.http.set_default_headers(profile.http_headers())

    async def _submit_forms(self, ctx, crawl, outcome: ModuleOutcome) -> None:
        """Submit a bounded set of non-destructive forms with canary values."""
        planned = plan_submissions(crawl.forms, ctx.base_url, int(ctx.options.submit_forms_max))
        if not planned:
            ctx.note("Form submission: no forms discovered")
            return
        allowed = sum(1 for target in planned if target.allowed)
        ctx.note(
            f"Form submission: {allowed} allowed, {len(planned) - allowed} refused by the deny-list"
        )
        if allowed:
            await ctx.emit(
                EventType.OPERATION,
                f"Submitting {allowed} form(s) with canary values",
            )
        results = await submit_forms(
            ctx.http,
            planned,
            delay=float(ctx.options.submit_forms_delay),
            cancel=ctx.cancel,
        )
        for submission in results:
            ctx.interactions.append(
                Interaction(
                    kind="form",
                    url=submission.url,
                    method=submission.method,
                    detail=submission.describe(),
                    fields=dict(submission.fields),
                    status=submission.status,
                    refused=submission.refused,
                    error=submission.error,
                )
            )
            if submission.refused:
                ctx.note(f"Form refused: {submission.url} ({submission.refused})")
        sent = [submission for submission in results if submission.sent]
        outcome.notes.append(
            f"Form submission: {len(sent)} submitted, "
            f"{len(results) - len(sent)} refused or failed."
        )

    def _record_click_chains(self, ctx) -> None:
        """Turn the renderer's click log into report interactions."""
        report = getattr(ctx, "render_report", None)
        for click in list(getattr(report, "clicks", []) or []):
            if click.skipped_reason:
                continue
            ctx.interactions.append(
                Interaction(
                    kind="click-chain" if click.depth > 1 else "click",
                    url=click.page_url,
                    detail=" -> ".join(click.chain) if click.chain else click.label,
                    status=len(click.requests),
                    error=click.error,
                )
            )
