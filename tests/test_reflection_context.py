"""Where a reflected value actually landed - the attribute/body confusion."""

from __future__ import annotations

import pytest

from zerospecter.checks.injection import reflection_context

CANARY = "zs7f3a91c"


def where(markup: str) -> str:
    return reflection_context(markup, markup.find(CANARY))


@pytest.mark.parametrize(
    "markup,expected",
    [
        # the bug from the testfire run: a class attribute earlier in the line
        # made a plain-text reflection look like attribute context
        (f'<p class="lead">You searched for {CANARY}</p>', "body"),
        (f"<p>{CANARY}</p>", "body"),
        (f'<div><span id="r">{CANARY}</span></div>', "body"),
        (f'<a href="/x?a=1">{CANARY}</a>', "body"),
        (f'<input type="text" name="q" value="{CANARY}">', "attribute"),
        (f"<img src='/{CANARY}'>", "attribute"),
        (f'<script>var q = "{CANARY}";</script>', "script"),
        (f"<script>var q = '{CANARY}';</script>", "script"),
        (f"<style>/* {CANARY} */</style>", "style"),
        (f"<!-- {CANARY} -->", "comment"),
        # a closed script block before the value does not make it script context
        (f'<script>var a = 1;</script><p>{CANARY}</p>', "body"),
    ],
)
def test_context_is_decided_by_markup_position(markup, expected):
    assert where(markup) == expected


def test_context_of_a_value_inside_a_tag_name_is_attribute():
    markup = f"<div data-x={CANARY}>"
    assert where(markup) == "attribute"
