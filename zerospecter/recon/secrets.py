"""Finding real secrets in client-side JavaScript, and masking them for the report.

A scanner that prints a live AWS key into a report has created a second
incident. Every value here is masked before it leaves this module: first and
last four characters only, never the middle, never the full string.

Rules are deliberately narrow - a specific prefix, a known length, a known
shape - and the entropy pass exists for everything that has no known prefix.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from enum import Enum

from ..core.models import Severity


class SecretKind(str, Enum):
    AWS_ACCESS_KEY = "aws-access-key"
    AWS_SECRET_KEY = "aws-secret-key"
    GOOGLE_API_KEY = "google-api-key"
    STRIPE_SECRET = "stripe-secret-key"
    STRIPE_PUBLISHABLE = "stripe-publishable-key"
    SLACK_TOKEN = "slack-token"
    SLACK_WEBHOOK = "slack-webhook"
    GITHUB_TOKEN = "github-token"
    GITLAB_TOKEN = "gitlab-token"
    JWT = "jwt"
    PRIVATE_KEY = "private-key"
    FIREBASE_CONFIG = "firebase-config"
    TWILIO_KEY = "twilio-key"
    SENDGRID_KEY = "sendgrid-key"
    MAILGUN_KEY = "mailgun-key"
    HEROKU_KEY = "heroku-key"
    NPM_TOKEN = "npm-token"
    HIGH_ENTROPY = "high-entropy-string"


@dataclass(frozen=True)
class SecretRule:
    kind: SecretKind
    label: str
    pattern: re.Pattern[str]
    severity: Severity
    #: What the key unlocks, in one line, for the finding's impact text.
    impact: str
    group: int = 0


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        SecretKind.AWS_ACCESS_KEY, "AWS access key id",
        re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b"),
        Severity.HIGH,
        "An AWS key id paired with its secret key gives full access to whatever that IAM "
        "user can do, which is usually the whole account.",
    ),
    SecretRule(
        SecretKind.AWS_SECRET_KEY, "AWS secret access key",
        re.compile(r"(?i)aws[_\- ]?(?:secret[_\- ]?)?(?:access[_\- ]?)?key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
        Severity.HIGH,
        "The secret half of an AWS credential: anyone holding it can sign requests as that user.",
        group=1,
    ),
    SecretRule(
        SecretKind.GOOGLE_API_KEY, "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        Severity.INFO,
        "Google API keys are public by design and shipped in browsers; they matter only when "
        "the key is unrestricted, so check the key's API restrictions in the console.",
    ),
    SecretRule(
        SecretKind.STRIPE_SECRET, "Stripe secret key",
        re.compile(r"\b(?:sk|rk)_(live|test)_[0-9A-Za-z]{16,}\b"),
        Severity.HIGH,
        "A live Stripe secret key can charge cards, read customers and issue refunds.",
    ),
    SecretRule(
        SecretKind.STRIPE_PUBLISHABLE, "Stripe publishable key",
        re.compile(r"\bpk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        Severity.INFO,
        "Publishable keys are meant to be public; no action beyond confirming that is intended.",
    ),
    SecretRule(
        SecretKind.SLACK_TOKEN, "Slack token",
        re.compile(r"\bxox[abposr]-[0-9A-Za-z\-]{10,}\b"),
        Severity.HIGH,
        "A Slack token reads and often posts to the workspace it belongs to.",
    ),
    SecretRule(
        SecretKind.SLACK_WEBHOOK, "Slack incoming webhook",
        re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+"),
        Severity.MEDIUM,
        "Anyone with the webhook URL can post messages into that Slack channel.",
    ),
    SecretRule(
        SecretKind.GITHUB_TOKEN, "GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{60,}\b"),
        Severity.HIGH,
        "A GitHub token reads private repositories and, depending on its scopes, can push code.",
    ),
    SecretRule(
        SecretKind.GITLAB_TOKEN, "GitLab token",
        re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}\b"),
        Severity.HIGH,
        "A GitLab personal access token can read and write projects as its owner.",
    ),
    SecretRule(
        SecretKind.JWT, "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        Severity.LOW,
        "A token in client code is only a problem if it is long-lived or signed with a key that "
        "is also exposed; check its expiry and claims.",
    ),
    SecretRule(
        SecretKind.PRIVATE_KEY, "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        Severity.HIGH,
        "A private key in a served file lets anyone impersonate the service or decrypt what it protects.",
    ),
    SecretRule(
        SecretKind.FIREBASE_CONFIG, "Firebase database URL",
        re.compile(r"https://[a-z0-9\-]+(?:\.firebaseio\.com|\.firebasedatabase\.app)"),
        Severity.INFO,
        "The URL itself is public. The risk is the database rules: a writable database lets "
        "anyone read or replace the data, so check the rules in the console.",
    ),
    SecretRule(
        SecretKind.TWILIO_KEY, "Twilio API key",
        re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
        Severity.HIGH,
        "A Twilio API key sends messages and makes calls billed to the account.",
    ),
    SecretRule(
        SecretKind.SENDGRID_KEY, "SendGrid API key",
        re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"),
        Severity.HIGH,
        "A SendGrid key can send mail as the domain, which is enough to phish its customers.",
    ),
    SecretRule(
        SecretKind.MAILGUN_KEY, "Mailgun API key",
        re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"),
        Severity.HIGH,
        "A Mailgun key can send mail as the domain and read its message logs.",
    ),
    SecretRule(
        SecretKind.HEROKU_KEY, "Heroku API key",
        re.compile(r"(?i)heroku[^\n]{0,40}?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"),
        Severity.HIGH,
        "A Heroku API key can read config vars - which usually contain every other secret - and deploy.",
        group=1,
    ),
    SecretRule(
        SecretKind.NPM_TOKEN, "npm token",
        re.compile(r"\bnpm_[0-9A-Za-z]{36}\b"),
        Severity.HIGH,
        "An npm token can publish packages under the account's scope.",
    ),
)

#: Words that make a nearby random string worth a second look.
KEY_WORDS = (
    "api_key", "apikey", "api-key", "secret", "token", "password", "passwd",
    "credential", "private_key", "access_key", "auth", "bearer", "client_secret",
)

_CANDIDATE = re.compile(r"[A-Za-z0-9+/_\-]{20,}")
ENTROPY_THRESHOLD = 4.2
MASK_MIN_LENGTH = 12


def entropy(value: str) -> float:
    """Shannon entropy per character, in bits."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask(value: str) -> str:
    """First four and last four characters. The middle never leaves this module."""
    if len(value) < MASK_MIN_LENGTH:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


@dataclass(frozen=True)
class SecretHit:
    kind: SecretKind
    label: str
    severity: Severity
    impact: str
    line: int
    masked: str
    source: str = ""
    context: str = ""

    def describe(self) -> str:
        where = f"{self.source}:{self.line}" if self.source else f"line {self.line}"
        return f"{self.label} at {where} - value {self.masked}"


def _line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def find_secrets(text: str, source: str = "", max_hits: int = 60) -> list[SecretHit]:
    """Every rule hit plus entropy candidates, de-duplicated by position."""
    if not text:
        return []
    hits: list[SecretHit] = []
    taken: set[tuple[int, int]] = set()

    for rule in RULES:
        for match in rule.pattern.finditer(text):
            value = match.group(rule.group) if rule.group else match.group(0)
            if not value:
                continue
            start, end = match.span(rule.group if rule.group else 0)
            if any(start < t_end and end > t_start for t_start, t_end in taken):
                continue
            taken.add((start, end))
            hits.append(
                SecretHit(
                    kind=rule.kind,
                    label=rule.label,
                    severity=rule.severity,
                    impact=rule.impact,
                    line=_line_number(text, match.start()),
                    masked=mask(value),
                    source=source,
                )
            )
            if len(hits) >= max_hits:
                return hits

    for match in _CANDIDATE.finditer(text):
        if len(hits) >= max_hits:
            break
        start, end = match.span()
        if any(start < t_end and end > t_start for t_start, t_end in taken):
            continue
        candidate = match.group(0)
        if entropy(candidate) < ENTROPY_THRESHOLD:
            continue
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        line_text = text[line_start : line_end if line_end != -1 else len(text)].lower()
        if not any(word in line_text for word in KEY_WORDS):
            continue
        taken.add((start, end))
        hits.append(
            SecretHit(
                kind=SecretKind.HIGH_ENTROPY,
                label="High-entropy string next to a key-like name",
                severity=Severity.MEDIUM,
                impact=(
                    "A random-looking value sits beside a key, token or password name. It may be "
                    "a real credential; confirm it before rotating anything."
                ),
                line=_line_number(text, start),
                masked=mask(candidate),
                source=source,
                context=_snippet(line_text),
            )
        )
    return hits


def _snippet(line: str, limit: int = 60) -> str:
    line = " ".join(line.split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


def severity_rank(severity: Severity) -> int:
    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    return order.index(severity) if severity in order else len(order)


__all__ = [
    "KEY_WORDS",
    "RULES",
    "SecretHit",
    "SecretKind",
    "SecretRule",
    "entropy",
    "find_secrets",
    "mask",
    "severity_rank",
]
