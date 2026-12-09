"""The YAML template engine: parsing, matchers, and refusing bad files."""

from __future__ import annotations

import pytest

from zerospecter.core.models import Severity
from zerospecter.templating import (
    Matcher,
    TemplateError,
    collect_templates,
    load_templates,
    parse_template,
)

GOOD = {
    "id": "admin-panel",
    "info": {"name": "Admin panel", "severity": "high", "description": "reachable"},
    "request": {"method": "GET", "path": "/admin"},
    "matchers": [{"type": "status", "value": 200}],
}


def test_a_complete_template_parses():
    template = parse_template(GOOD)
    assert template.id == "admin-panel"
    assert template.severity is Severity.HIGH
    assert template.method == "GET"
    assert template.matchers[0].type == "status"


def test_missing_id_is_refused():
    with pytest.raises(TemplateError):
        parse_template({**GOOD, "id": ""})


def test_unknown_severity_is_refused():
    with pytest.raises(TemplateError):
        parse_template({**GOOD, "info": {**GOOD["info"], "severity": "apocalyptic"}})


def test_no_matchers_is_refused():
    with pytest.raises(TemplateError):
        parse_template({**GOOD, "matchers": []})


def test_unknown_matcher_type_is_refused():
    with pytest.raises(TemplateError):
        parse_template({**GOOD, "matchers": [{"type": "vibes", "value": "x"}]})


def test_header_matcher_needs_a_name():
    with pytest.raises(TemplateError):
        parse_template({**GOOD, "matchers": [{"type": "header", "value": "nginx"}]})


@pytest.mark.parametrize(
    "matcher,expected",
    [
        (Matcher(type="status", value="200"), True),
        (Matcher(type="status", value="404"), False),
        (Matcher(type="word", value="admin"), True),
        (Matcher(type="word", value="nothing-here"), False),
        (Matcher(type="regex", value=r"admin\s+panel"), True),
        (Matcher(type="regex", value=r"^nope$"), False),
        (Matcher(type="header", name="server", value="nginx"), True),
        (Matcher(type="header", name="server", value="apache"), False),
    ],
)
def test_matchers_decide_on_the_response(matcher, expected):
    headers = {"server": "nginx/1.24", "location": "/login"}
    body = "<h1>Admin panel</h1>"
    assert matcher.matches(200, headers, body) is expected


def test_and_or_conditions():
    template = parse_template(
        {
            **GOOD,
            "matchers": [
                {"type": "status", "value": 200},
                {"type": "word", "value": "absent"},
            ],
        }
    )
    assert template.satisfied(200, {}, "nothing here") is False
    template.condition = "or"
    assert template.satisfied(200, {}, "nothing here") is True


def test_path_is_resolved_against_the_base_url():
    template = parse_template({**GOOD, "request": {"path": "/admin?x=1"}})
    assert template.url_for("https://example.test/") == "https://example.test/admin?x=1"


def test_baseurl_placeholder_is_substituted():
    template = parse_template({**GOOD, "request": {"path": "{{BaseURL}}/admin"}})
    assert template.url_for("https://example.test") == "https://example.test/admin"


def test_load_templates_reports_bad_files_without_failing(tmp_path):
    (tmp_path / "good.yaml").write_text(
        "id: ok\ninfo:\n  name: Ok\nrequest:\n  path: /\nmatchers:\n  - type: status\n    value: 200\n"
    )
    (tmp_path / "bad.yaml").write_text("id: broken\nmatchers: []\n")
    (tmp_path / "broken.yaml").write_text("id: [unclosed\n")
    templates, problems = load_templates(tmp_path)
    assert [t.id for t in templates] == ["ok"]
    assert len(problems) == 2


def test_shipped_templates_load_and_cover_every_matcher_type():
    templates, problems = collect_templates([])
    assert not problems
    ids = {t.id for t in templates}
    assert {"admin-panel-reachable", "debug-endpoint-exposed"} <= ids
    kinds = {m.type for t in templates for m in t.matchers}
    assert {"status", "word", "regex", "header"} <= kinds


def test_duplicate_ids_across_directories_are_reported(tmp_path):
    (tmp_path / "dup.yaml").write_text(
        "id: admin-panel-reachable\ninfo:\n  name: Dup\nrequest:\n  path: /\n"
        "matchers:\n  - type: status\n    value: 200\n"
    )
    templates, problems = collect_templates([str(tmp_path)])
    assert any("duplicate template id" in problem for problem in problems)
