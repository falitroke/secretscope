"""Tests for the built-in detection rules."""

import pytest

from secretscope.rules import BUILTIN_RULES, RULES_BY_ID

# (rule_id, sample line that should trigger it)
POSITIVE_SAMPLES = [
    ("aws-access-key-id", "aws_key = AKIAIOSFODNN7EXAMPLE"),
    ("github-pat", "token: ghp_16C7e42F292c6912E7710c838347Ae178B4a"),
    ("github-fine-grained-pat", "github_pat_11ABCDEF02_random_string_goes_here_99"),
    ("openai-api-key", "OPENAI_KEY=sk-proj-AbC0123456789xyzKEYVALUE"),
    ("anthropic-api-key", "ANTHROPIC_API_KEY=sk-ant-api03-AbCdEf123456789"),
    ("slack-token", "xoxb-123456789012-AbCdEfGhIjKl"),
    ("slack-webhook", "https://hooks.slack.com/services/T02AAAABBB/B02CCCCC/DDDeeeeFFFFgggHHH"),
    ("stripe-secret-key", "STRIPE_SECRET_KEY=sk_live_51H8xyzABCDEF"),
    ("google-api-key", "AIzaSyA1234567890abcdefghijklmnopqrstuv"),
    ("sendgrid-api-key", "SG.aBcDeF1234567890abcd.abCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"),
    ("npm-token", "npm_16C7e42F292c6912E7710c838347Ae178B4a"),
    ("private-key-block", "-----BEGIN RSA PRIVATE KEY-----"),
    ("database-url", "postgresql://admin:s3cr3tP4ss@db.internal:5432/app"),
    ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456_sign"),
    ("generic-api-key", "api_key = 9fKz2LmQ8vRx4TwN"),
    ("basic-auth-url", "https://user:hunter2token@internal.example.com/api"),
]


@pytest.mark.parametrize("rule_id,line", POSITIVE_SAMPLES)
def test_rule_detects_sample(rule_id, line):
    rule = RULES_BY_ID[rule_id]
    match = rule.regex.search(line)
    assert match is not None, f"{rule_id} should match: {line!r}"
    assert match.group(1), f"{rule_id} should capture the secret"


@pytest.mark.parametrize("rule", BUILTIN_RULES, ids=lambda r: r.rule_id)
def test_rule_metadata_is_sane(rule):
    assert rule.rule_id == rule.rule_id.strip().lower()
    assert rule.severity in {"low", "medium", "high"}
    assert rule.description
    assert rule.regex.groups >= 1


NEGATIVE_SAMPLES = [
    "the quick brown fox jumps over the lazy dog",
    "def calculate_total(items, tax_rate=0.21):",
    "SELECT id, name FROM customers ORDER BY name;",
    "# TODO: move this to environment variables",
    "version = '1.4.2'",
]


@pytest.mark.parametrize("line", NEGATIVE_SAMPLES)
def test_plain_code_does_not_trigger_provider_rules(line):
    triggered = {
        rule.rule_id
        for rule in BUILTIN_RULES
        if rule.rule_id not in {"generic-api-key", "high-entropy-hex", "basic-auth-url"}
        and rule.regex.search(line)
    }
    assert not triggered, f"unexpected rules fired on {line!r}: {triggered}"