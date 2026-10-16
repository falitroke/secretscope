"""Tests for reporters and configuration loading."""

import json

from secretscope.config import load_settings
from secretscope.reporters import render, render_json, render_sarif, render_table
from secretscope.scanner import Finding


def _finding(**overrides):
    base = dict(
        path="config/app.env",
        line_number=12,
        rule_id="aws-access-key-id",
        description="AWS access key ID",
        severity="high",
        secret="AKIAIOSFODNN7EXAMPLE",
    )
    base.update(overrides)
    return Finding(**base)


def test_table_output_contains_location_and_redaction():
    out = render_table([_finding()])
    assert "config/app.env:12" in out
    assert "aws-access-key-id" in out
    assert "AKIA" in out
    # full secret should not be printed verbatim
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_table_empty_message():
    assert "No secrets found" in render_table([])


def test_json_output_is_valid_and_summarised():
    out = render_json([_finding(), _finding(rule_id="jwt", severity="medium")])
    payload = json.loads(out)
    assert payload["tool"] == "secretscope"
    assert payload["summary"]["total"] == 2
    assert len(payload["findings"]) == 2


def test_sarif_output_is_valid():
    out = render_sarif([_finding()])
    payload = json.loads(out)
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "secretscope"
    result = run["results"][0]
    assert result["ruleId"] == "aws-access-key-id"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 12


def test_render_dispatch():
    assert json.loads(render([_finding()], "json"))["summary"]["total"] == 1
    assert json.loads(render([_finding()], "sarif"))["version"] == "2.1.0"
    assert "aws-access-key-id" in render([_finding()], "table")


def test_load_settings_defaults():
    settings = load_settings()
    assert settings.format == "table"
    assert settings.allow_rules == []


def test_load_settings_from_file(tmp_path):
    cfg = tmp_path / ".secretscope.ini"
    cfg.write_text(
        "[scan]\nmin_severity = high\nformat = json\n"
        "[allowlist]\nrules = generic-api-key\npaths = docs/*\n",
        encoding="utf-8",
    )
    settings = load_settings(config_path=str(cfg))
    assert settings.min_severity == "high"
    assert settings.format == "json"
    assert settings.allow_rules == ["generic-api-key"]
    assert settings.allow_paths == ["docs/*"]


def test_load_settings_missing_explicit_file():
    try:
        load_settings(config_path="does_not_exist.ini")
        assert False, "should raise"
    except FileNotFoundError:
        pass