"""Command line interface for SecretScope."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .config import load_settings
from .reporters import render
from .rules import BUILTIN_RULES
from .scanner import DEFAULT_MAX_FILE_SIZE, AllowList, SecretScanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretscope",
        description="Fast, zero-dependency secret scanner for files and git history.",
        epilog=(
            "examples:\n"
            "  secretscope .\n"
            "  secretscope src/ config/ --format json\n"
            "  secretscope . --git --history-depth 500\n"
            "  secretscope . --min-severity high --format sarif > results.sarif\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="files or directories to scan (default: current directory)",
    )
    parser.add_argument("--git", action="store_true", help="also scan git-tracked files and history")
    parser.add_argument(
        "--history-depth",
        type=int,
        default=None,
        metavar="N",
        help="limit git history scan to the N most recent commits",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "sarif"],
        default=None,
        help="output format (default: table, or value from config file)",
    )
    parser.add_argument("--config", default=None, metavar="FILE", help="config file to read")
    parser.add_argument(
        "--max-file-size",
        type=int,
        default=None,
        metavar="BYTES",
        help=f"skip files larger than this (default: {DEFAULT_MAX_FILE_SIZE})",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default=None,
        help="only report findings at or above this severity",
    )
    parser.add_argument(
        "--allow-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="silence a rule (repeatable)",
    )
    parser.add_argument(
        "--allow-path",
        action="append",
        default=[],
        metavar="GLOB",
        help="silence findings under a path glob (repeatable)",
    )
    parser.add_argument(
        "--no-fail",
        action="store_true",
        help="always exit 0 even when findings exist",
    )
    parser.add_argument("--version", action="version", version=f"secretscope {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except FileNotFoundError as exc:
        print(f"secretscope: {exc}", file=sys.stderr)
        return 2

    max_file_size = args.max_file_size if args.max_file_size is not None else settings.max_file_size
    min_severity = args.min_severity or settings.min_severity
    fmt = args.format or settings.format

    allow_list = AllowList(
        rules=frozenset(args.allow_rule) | frozenset(settings.allow_rules),
        paths=tuple(args.allow_path) + tuple(settings.allow_paths),
    )

    scanner = SecretScanner(
        allow_list=allow_list,
        max_file_size=max_file_size,
        min_severity=min_severity,
    )

    try:
        if args.git:
            findings = list(scanner.scan_git(history_depth=args.history_depth))
        else:
            findings = list(scanner.scan_paths(args.paths))
    except FileNotFoundError as exc:
        print(f"secretscope: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("secretscope: interrupted", file=sys.stderr)
        return 130

    print(render(findings, fmt))

    total = len(findings)
    if fmt == "table":
        print(
            f"\n{total} finding(s) across {scanner.files_scanned} file(s) scanned "
            f"({len(BUILTIN_RULES)} active rules).",
            file=sys.stderr,
        )

    if total and not args.no_fail:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())