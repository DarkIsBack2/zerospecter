"""Run the YAML templates that ship with the tool, and any the user adds."""

from __future__ import annotations

from ..core.models import Confidence, Finding, Severity
from ..templating import Template, collect_templates
from .base import BaseCheck, CheckMeta
from .registry import register

MAX_TEMPLATE_REQUESTS = 60


@register
class YamlTemplateCheck(BaseCheck):
    meta = CheckMeta(
        name="yaml-templates",
        title="Custom YAML template matched",
        description=(
            "Loads the YAML templates shipped with the tool and every template in the "
            "directories given with --templates-dir, sends each template's request and reports "
            "the ones whose matchers agree with the response."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        category="general",
        remediation="Each template carries its own remediation text.",
        references=["https://owasp.org/www-project-web-security-testing-guide/"],
        scan_type="active",
        impact="low",
    )

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []
        directories = list(self.ctx.extra.get("template_dirs") or [])
        templates, problems = collect_templates(directories)
        for problem in problems:
            self.ctx.note(f"template ignored: {problem}")
        if not templates:
            self.ctx.note("yaml-templates: no templates were loaded.")
            return findings

        for template in templates[:MAX_TEMPLATE_REQUESTS]:
            if self.ctx.cancelled:
                break
            result = await self._send(template)
            if result is None:
                continue
            if not template.satisfied(result.status, result.headers, result.body or ""):
                continue
            findings.append(self._finding(template, result))
        if findings:
            self.ctx.note(
                f"yaml-templates: {len(findings)} of {len(templates)} template(s) matched."
            )
        return findings

    async def _send(self, template: Template):
        url = template.url_for(self.ctx.base_url)
        headers = dict(template.headers)
        if template.body is not None and template.method in ("POST", "PUT", "PATCH"):
            return await self.ctx.http.request(
                template.method, url, headers=headers, data=template.body
            )
        return await self.ctx.http.request(template.method, url, headers=headers)

    def _finding(self, template: Template, result) -> Finding:
        return self.make_finding(
            title=template.name,
            severity=template.severity,
            confidence=Confidence.HIGH,
            endpoint=result.final_url or template.url_for(self.ctx.base_url),
            method=template.method,
            status_code=result.status,
            evidence=(
                f"template '{template.id}' matched ({template.condition}: "
                + ", ".join(f"{m.type}" for m in template.matchers)
                + f"); status {result.status}"
            ),
            impact=template.description or self.meta.description,
            remediation=template.remediation or None,
            references=template.references or None,
            cwe=template.cwe,
        )
