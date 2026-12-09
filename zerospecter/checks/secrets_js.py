"""Secrets in the JavaScript the site serves to every visitor."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from ..core.models import Confidence, Finding, Severity
from ..recon.secrets import SecretHit, find_secrets, severity_rank
from .base import BaseCheck, CheckMeta
from .registry import register

MAX_SCRIPTS = 40
MAX_FINDINGS = 25
MAX_BYTES = 512 * 1024


@register
class JavaScriptSecretsCheck(BaseCheck):
    meta = CheckMeta(
        name="javascript-secrets",
        title="Credentials and API keys in client-side JavaScript",
        description=(
            "Reads every script the crawler found, plus the inline scripts in the pages it "
            "already downloaded, and matches known credential formats (AWS, Google, Stripe, "
            "Slack, GitHub, GitLab, Twilio, SendGrid, Mailgun, Heroku, npm, JWTs and private "
            "key blocks) along with high-entropy strings next to key-like names. Values are "
            "masked in the report."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.CERTAIN,
        category="exposure",
        remediation=(
            "Move secrets server-side and rotate every key that was served. A key in "
            "JavaScript is public the moment the page loads, even if it is obfuscated."
        ),
        references=[
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        ],
        cwe="CWE-798",
        cvss=7.5,
        scan_type="passive",
        impact="none",
    )

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        crawl = self.ctx.crawl
        if crawl is None:
            return findings

        sources: dict[str, str] = {}
        for url, body in (crawl.script_bodies or {}).items():
            if body:
                sources[url] = body
        for url in crawl.scripts[:MAX_SCRIPTS]:
            if url in sources:
                continue
            result = await self.get(url)
            if result is None or result.error or not result.body:
                continue
            sources[url] = result.body[:MAX_BYTES]

        if not sources:
            self.ctx.note("javascript-secrets: no scripts were available to read.")
            return findings

        hits: list[tuple[str, SecretHit]] = []
        for url, body in sources.items():
            for hit in find_secrets(body, source=url):
                hits.append((url, hit))
        hits.sort(key=lambda pair: severity_rank(pair[1].severity))

        seen: set[tuple[str, str]] = set()
        for url, hit in hits:
            key = (url, hit.masked)
            if key in seen:
                continue
            seen.add(key)
            findings.append(self._finding(url, hit))
            if len(findings) >= MAX_FINDINGS:
                self.ctx.note(
                    f"javascript-secrets: stopped after {MAX_FINDINGS} findings; "
                    "rotate what is listed here and re-run."
                )
                break

        if findings:
            self.ctx.note(
                f"javascript-secrets: {len(findings)} exposed credential(s) across "
                f"{len(sources)} script file(s). Values are masked in this report."
            )
        return findings

    def _finding(self, url: str, hit: SecretHit) -> Finding:
        host = urlsplit(self.ctx.base_url).hostname or self.ctx.base_url
        return self.make_finding(
            title=f"{hit.label} served in client-side JavaScript",
            severity=hit.severity,
            confidence=Confidence.CERTAIN if hit.kind.value != "high-entropy-string" else Confidence.MEDIUM,
            endpoint=url,
            evidence=(
                f"{hit.label} at line {hit.line} of {_relative(url, self.ctx.base_url)}; "
                f"value {hit.masked} (masked, first and last four characters only)"
            ),
            impact=hit.impact,
            cwe="CWE-798",
        )


def _relative(url: str, base: str) -> str:
    """A short path for the evidence line; the endpoint carries the full URL."""
    try:
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query[:40]}"
        return path
    except ValueError:  # pragma: no cover - defensive
        return urljoin(base, url)
