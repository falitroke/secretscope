"""Tests for the scanning engine (files, text, allowlists)."""

from pathlib import Path

from secretscope.scanner import AllowList, SecretScanner


def test_scan_text_finds_secret():
    scanner = SecretScanner()
    text = "config:\n  aws_key = AKIAIOSFODNN7EXAMPLE\n  region = eu-west-1\n"
    findings = list(scanner.scan_text(text, origin="config.yaml"))
    assert len(findings) == 1
    assert findings[0].rule_id == "aws-access-key-id"
    assert findings[0].line_number == 2


def test_scan_text_ignores_clean_content():
    scanner = SecretScanner()
    assert list(scanner.scan_text("nothing to see\nhere either\n")) == []


def test_scan_file_respects_max_size(tmp_path: Path):
    target = tmp_path / "big.env"
    target.write_text("TOKEN=abcdefghijklmnopqrstuvwxyz0123456789\n", encoding="utf-8")
    scanner = SecretScanner(max_file_size=10)
    assert list(scanner.scan_paths([str(target)])) == []
    scanner_big = SecretScanner(max_file_size=1024)
    assert len(list(scanner_big.scan_paths([str(target)]))) >= 1


def test_scan_file_skips_binaries(tmp_path: Path):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE\x00")
    scanner = SecretScanner()
    assert list(scanner.scan_paths([str(target)])) == []


def test_scan_paths_walks_directories(tmp_path: Path):
    (tmp_path / "a.env").write_text("API_KEY=9fKz2LmQ8vRx4TwN\n", encoding="utf-8")
    nested = tmp_path / "sub"
    nested.mkdir()
    (nested / "b.env").write_text("API_KEY=Jk8sZx3LwQ2vRt7N\n", encoding="utf-8")
    scanner = SecretScanner()
    findings = list(scanner.scan_paths([str(tmp_path)]))
    assert {f.path for f in findings} == {str(tmp_path / "a.env"), str(nested / "b.env")}
    assert scanner.files_scanned == 2


def test_allow_list_by_rule(tmp_path: Path):
    target = tmp_path / "a.env"
    target.write_text("API_KEY=9fKz2LmQ8vRx4TwN\n", encoding="utf-8")
    allow = AllowList(rules=frozenset({"generic-api-key"}))
    scanner = SecretScanner(allow_list=allow)
    findings = list(scanner.scan_paths([str(target)]))
    assert "generic-api-key" not in {f.rule_id for f in findings}


def test_allow_list_by_path(tmp_path: Path):
    target = tmp_path / "vendor" / "keys.env"
    target.parent.mkdir()
    target.write_text("AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    allow = AllowList(paths=("*/vendor/*",))
    scanner = SecretScanner(allow_list=allow)
    assert list(scanner.scan_paths([str(tmp_path)])) == []


def test_min_severity_filter():
    scanner = SecretScanner(min_severity="high")
    findings = list(scanner.scan_text("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature_part\n"))
    assert all(f.severity == "high" for f in findings)


def test_missing_path_raises():
    scanner = SecretScanner()
    try:
        list(scanner.scan_paths(["no_such_dir_anywhere"]))
        assert False, "should raise"
    except FileNotFoundError:
        pass