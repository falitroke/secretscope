"""End-to-end tests for the CLI entry point."""

import json

from secretscope.cli import main


def test_cli_exit_code_and_table(tmp_path, capsys):
    (tmp_path / "app.env").write_text("aws_key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    code = main([str(tmp_path), "--format", "table", "--no-fail"])
    assert code == 0
    out = capsys.readouterr().out
    assert "aws-access-key-id" in out


def test_cli_exit_code_on_findings(tmp_path):
    (tmp_path / "app.env").write_text("aws_key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 1


def test_cli_clean_repo_exits_zero(tmp_path):
    (tmp_path / "main.py").write_text("print('hello')\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 0


def test_cli_json_format(tmp_path, capsys):
    (tmp_path / "app.env").write_text("aws_key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    main([str(tmp_path), "--format", "json", "--no-fail"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 1


def test_cli_missing_path(tmp_path, capsys):
    code = main([str(tmp_path / "nope")])
    assert code == 2
    assert "not found" in capsys.readouterr().err