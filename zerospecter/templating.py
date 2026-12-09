"""YAML templates: new checks without touching Python.

A template is a small YAML file with an id, some info, one request and a list of
matchers. The engine loads a directory of them at startup, sends each request
within scope, and reports a finding when the matchers agree.

Deliberately small: one request per template, no variables, no scripting. A
template can only describe a request and what its answer should look like, so a
downloaded template cannot do anything the scanner would not already do.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .core.models import Severity

MAX_TEMPLATES = 200
VALID_MATCHER_TYPES = ("status", "word", "regex", "header")
SEVERITIES = {severity.value: severity for severity in Severity}


class TemplateError(Exception):
    """A template file that cannot be used, with the reason."""


@dataclass
class Matcher:
    type: str
    value: str = ""
    part: str = "body"
    name: str = ""
    negative: bool = False

    def matches(self, status: int | None, headers: dict[str, str], body: str) -> bool:
        if self.type == "status":
            try:
                expected = int(self.value)
            except (TypeError, ValueError):
                return False
            return status == expected
        if self.type == "header":
            actual = headers.get(self.name.lower(), "")
            return self.value.lower() in actual.lower()
        haystack = headers.get("location", "") if self.part == "location" else body
        if self.type == "word":
            return self.value.lower() in (haystack or "").lower()
        if self.type == "regex":
            try:
                return re.search(self.value, haystack or "", re.IGNORECASE | re.MULTILINE) is not None
            except re.error:
                return False
        return False


@dataclass
class Template:
    id: str
    name: str
    severity: Severity = Severity.INFO
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str | None = None
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    matchers: list[Matcher] = field(default_factory=list)
    condition: str = "and"
    source: str = ""

    def url_for(self, base_url: str) -> str:
        base = base_url.rstrip("/")
        path = self.path.replace("{{BaseURL}}", base).replace("{{BaseUrl}}", base)
        if path.startswith(("http://", "https://")):
            return path
        return f"{base}/{path.lstrip('/')}"

    def satisfied(self, status: int | None, headers: dict[str, str], body: str) -> bool:
        if not self.matchers:
            return False
        results = [matcher.matches(status, headers, body) for matcher in self.matchers]
        if self.condition == "or":
            return any(results)
        return all(results)


def _as_matcher(raw: object, where: str) -> Matcher:
    if not isinstance(raw, dict):
        raise TemplateError(f"{where}: a matcher must be a mapping")
    kind = str(raw.get("type", "")).lower()
    if kind not in VALID_MATCHER_TYPES:
        raise TemplateError(
            f"{where}: matcher type {kind!r} is not one of {', '.join(VALID_MATCHER_TYPES)}"
        )
    if kind == "header" and not raw.get("name"):
        raise TemplateError(f"{where}: a header matcher needs a name")
    return Matcher(
        type=kind,
        value=str(raw.get("value", "")),
        part=str(raw.get("part", "body")).lower(),
        name=str(raw.get("name", "")),
        negative=bool(raw.get("negative", False)),
    )


def parse_template(data: object, source: str = "") -> Template:
    if not isinstance(data, dict):
        raise TemplateError(f"{source}: a template must be a mapping")
    template_id = str(data.get("id") or "").strip()
    if not template_id:
        raise TemplateError(f"{source}: missing id")
    info = data.get("info") or {}
    if not isinstance(info, dict):
        raise TemplateError(f"{source}: info must be a mapping")
    severity_raw = str(info.get("severity", "info")).lower()
    if severity_raw not in SEVERITIES:
        raise TemplateError(
            f"{source}: severity {severity_raw!r} is not one of {', '.join(SEVERITIES)}"
        )
    request = data.get("request") or {}
    if not isinstance(request, dict):
        raise TemplateError(f"{source}: request must be a mapping")
    matchers_raw = data.get("matchers") or []
    if not isinstance(matchers_raw, list) or not matchers_raw:
        raise TemplateError(f"{source}: at least one matcher is required")
    matchers = [_as_matcher(item, f"{source} ({template_id})") for item in matchers_raw]
    condition = str(data.get("matchers_condition", "and")).lower()
    if condition not in ("and", "or"):
        raise TemplateError(f"{source}: matchers_condition must be 'and' or 'or'")
    headers = request.get("headers") or {}
    if not isinstance(headers, dict):
        raise TemplateError(f"{source}: request.headers must be a mapping")
    return Template(
        id=template_id,
        name=str(info.get("name") or template_id),
        severity=SEVERITIES[severity_raw],
        description=str(info.get("description") or ""),
        remediation=str(info.get("remediation") or ""),
        references=[str(item) for item in (info.get("references") or [])],
        cwe=info.get("cwe"),
        method=str(request.get("method", "GET")).upper(),
        path=str(request.get("path", "/")),
        headers={str(k): str(v) for k, v in headers.items()},
        body=request.get("body"),
        matchers=matchers,
        condition=condition,
        source=source,
    )


def load_templates(directory: Path | str) -> tuple[list[Template], list[str]]:
    """Every usable template in a directory, plus one line per file that was not."""
    path = Path(directory).expanduser()
    templates: list[Template] = []
    problems: list[str] = []
    if not path.is_dir():
        return templates, [f"{path}: not a directory"]
    files = sorted([*path.glob("*.yaml"), *path.glob("*.yml")])
    for file in files[:MAX_TEMPLATES]:
        try:
            data = yaml.safe_load(file.read_text(encoding="utf-8"))
            templates.append(parse_template(data, source=file.name))
        except TemplateError as exc:
            problems.append(str(exc))
        except (yaml.YAMLError, OSError) as exc:
            problems.append(f"{file.name}: {type(exc).__name__}: {exc}")
    return templates, problems


def default_templates_dir() -> Path:
    """Templates that ship with the tool."""
    return Path(__file__).parent / "templates"


def collect_templates(directories: list[str] | None = None) -> tuple[list[Template], list[str]]:
    """The shipped templates plus every directory the user pointed at."""
    roots = [default_templates_dir()]
    roots.extend(Path(item).expanduser() for item in (directories or []))
    templates: list[Template] = []
    problems: list[str] = []
    seen: set[str] = set()
    for root in roots:
        found, issues = load_templates(root)
        for template in found:
            if template.id in seen:
                problems.append(f"{template.source}: duplicate template id {template.id!r} ignored")
                continue
            seen.add(template.id)
            templates.append(template)
        problems.extend(issues)
    return templates, problems


__all__ = [
    "MAX_TEMPLATES",
    "Matcher",
    "Template",
    "TemplateError",
    "collect_templates",
    "default_templates_dir",
    "load_templates",
    "parse_template",
]
