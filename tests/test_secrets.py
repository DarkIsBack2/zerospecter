"""Secret detection: real formats, masking, and no false positives on noise."""

from __future__ import annotations

import pytest

from zerospecter.core.models import Severity
from zerospecter.recon.secrets import SecretKind, entropy, find_secrets, mask

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GOOGLE_KEY = "AIzaSyD-1234567890abcdefghijklmnopqrstu"
STRIPE_LIVE = "sk_" + "live_" + "51H8xYzABCdefGHIjklMNOpqr"
SLACK = "xoxb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
WEBHOOK = "https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
GITHUB = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
GITLAB = "glpat-AbCdEfGhIjKlMnOpQrSt"
JWT = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)
SENDGRID = "SG." + "a" * 22 + "." + "b" * 43
TWILIO = "SK" + "0" * 32


def kinds(text: str) -> set[SecretKind]:
    return {hit.kind for hit in find_secrets(text)}


@pytest.mark.parametrize(
    "text,expected",
    [
        (f'var k = "{AWS_KEY}";', SecretKind.AWS_ACCESS_KEY),
        (f'var g = "{GOOGLE_KEY}";', SecretKind.GOOGLE_API_KEY),
        (f'var s = "{STRIPE_LIVE}";', SecretKind.STRIPE_SECRET),
        (f'var t = "{SLACK}";', SecretKind.SLACK_TOKEN),
        (f'var h = "{WEBHOOK}";', SecretKind.SLACK_WEBHOOK),
        (f'var t = "{GITHUB}";', SecretKind.GITHUB_TOKEN),
        (f'var t = "{GITLAB}";', SecretKind.GITLAB_TOKEN),
        (f'var t = "{JWT}";', SecretKind.JWT),
        (f'var s = "{SENDGRID}";', SecretKind.SENDGRID_KEY),
        (f'var t = "{TWILIO}";', SecretKind.TWILIO_KEY),
        ('var u = "https://demo-default-rtdb.firebaseio.com";', SecretKind.FIREBASE_CONFIG),
        ('var k = "-----BEGIN RSA PRIVATE KEY-----";', SecretKind.PRIVATE_KEY),
        ('var k = "npm_' + "a" * 36 + '";', SecretKind.NPM_TOKEN),
        ('var k = "key-' + "a" * 32 + '";', SecretKind.MAILGUN_KEY),
    ],
)
def test_each_known_format_is_recognised(text, expected):
    assert expected in kinds(text)


def test_aws_secret_key_needs_the_assignment_shape():
    text = 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
    assert SecretKind.AWS_SECRET_KEY in kinds(text)


def test_a_bare_random_string_is_not_a_secret():
    text = 'var id = "q8Zr2LmX9vT4pK1sB7nW3yH6jC5dF0gA";'
    assert find_secrets(text) == []


def test_high_entropy_next_to_a_key_word_is_flagged():
    text = 'var api_key = "q8Zr2LmX9vT4pK1sB7nW3yH6jC5dF0gA";'
    hits = find_secrets(text)
    assert any(hit.kind is SecretKind.HIGH_ENTROPY for hit in hits)


def test_every_value_is_masked():
    hits = find_secrets(f'var k = "{AWS_KEY}"; var t = "{GITHUB}";')
    assert hits
    for hit in hits:
        assert AWS_KEY not in hit.masked
        assert GITHUB not in hit.masked
        assert hit.masked.startswith("AKIA") or hit.masked.startswith("ghp_")
        assert "..." in hit.masked


def test_mask_keeps_only_the_edges():
    assert mask("AKIAIOSFODNN7EXAMPLE") == "AKIA...MPLE"
    assert mask("short") == "*****"


def test_entropy_separates_random_from_english():
    assert entropy("aaaaaaaaaaaaaaaaaaaa") < 1.0
    assert entropy("q8Zr2LmX9vT4pK1sB7nW") > 3.5


def test_line_numbers_point_at_the_right_line():
    text = 'var a = 1;\nvar b = 2;\nvar k = "' + AWS_KEY + '";\n'
    hit = next(h for h in find_secrets(text) if h.kind is SecretKind.AWS_ACCESS_KEY)
    assert hit.line == 3


def test_severity_follows_what_the_key_unlocks():
    live = find_secrets(f'var s = "{STRIPE_LIVE}";')[0]
    public = find_secrets(f'var g = "{GOOGLE_KEY}";')[0]
    assert live.severity is Severity.HIGH
    assert public.severity is Severity.INFO


def test_one_value_is_reported_once():
    text = f'var k = "{AWS_KEY}"; // api_key {AWS_KEY}'
    hits = [h for h in find_secrets(text) if h.kind is SecretKind.AWS_ACCESS_KEY]
    assert len(hits) == 2  # two separate occurrences, each reported once
    assert len({(h.line, h.masked) for h in hits}) == 1


def test_empty_input_is_safe():
    assert find_secrets("") == []
