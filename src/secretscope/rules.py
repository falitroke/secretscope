"""Built-in detection rules.

Every rule ships a compiled regular expression whose first capture group
contains the secret value itself. Patterns deliberately avoid look-around
assertions so they stay close to plain ERE and behave predictably when
reused against ``git log`` output while scanning history.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern


@dataclass(frozen=True)
class Rule:
    """A single detection rule."""

    rule_id: str
    description: str
    severity: str  # "low" | "medium" | "high"
    regex: Pattern[str]
    entropy_min: float = 0.0


def _c(pattern: str) -> Pattern[str]:
    return re.compile(pattern)


BUILTIN_RULES: tuple[Rule, ...] = (
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        "high",
        _c(r"\b((?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})\b"),
    ),
    Rule(
        "aws-secret-access-key",
        "AWS secret access key near an 'aws secret' keyword",
        "high",
        _c(r"(?i)aws.{0,24}secret.{0,24}[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
    ),
    Rule(
        "github-pat",
        "GitHub personal access token",
        "high",
        _c(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"),
    ),
    Rule(
        "github-fine-grained-pat",
        "GitHub fine-grained personal access token",
        "high",
        _c(r"\b(github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    Rule(
        "openai-api-key",
        "OpenAI API key",
        "high",
        _c(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
    ),
    Rule(
        "anthropic-api-key",
        "Anthropic API key",
        "high",
        _c(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
    ),
    Rule(
        "slack-token",
        "Slack token",
        "high",
        _c(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    Rule(
        "slack-webhook",
        "Slack incoming webhook URL",
        "medium",
        _c(r"(https://hooks\.slack\.com/services/[A-Za-z0-9_/]+)"),
    ),
    Rule(
        "stripe-secret-key",
        "Stripe secret or restricted key",
        "high",
        _c(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,})\b"),
    ),
    Rule(
        "google-api-key",
        "Google (GCP) API key",
        "high",
        _c(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ),
    Rule(
        "sendgrid-api-key",
        "SendGrid API key",
        "high",
        _c(r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})\b"),
    ),
    Rule(
        "npm-token",
        "npm access token",
        "high",
        _c(r"\b(npm_[A-Za-z0-9]{36})\b"),
    ),
    Rule(
        "private-key-block",
        "PEM private key block",
        "high",
        _c(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
    ),
    Rule(
        "database-url",
        "Database connection URL with embedded credentials",
        "high",
        _c(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)"
            r"://[^\s:@'\"]+:[^\s@'\"]+@[^\s'\"]+)"
        ),
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        "medium",
        _c(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
    ),
    Rule(
        "generic-api-key",
        "Generic API key / secret assignment",
        "medium",
        _c(
            r"(?i)\b(?:api[_-]?key|secret|token|passw(?:or)?d|pwd|access[_-]?key)"
            r"\b['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{8,})"
        ),
        entropy_min=2.0,
    ),
    Rule(
        "high-entropy-hex",
        "High-entropy hex string (potential key or hash)",
        "low",
        _c(r"\b([a-fA-F0-9]{32,})\b"),
        entropy_min=3.2,
    ),
    Rule(
        "basic-auth-url",
        "URL with basic-auth credentials",
        "medium",
        _c(r"\b(https?://[^\s/'\"]+:[^\s/'\"]+@[^\s/'\"]+)"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in BUILTIN_RULES}

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}