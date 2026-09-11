"""Core scanning engine.

Walks files (or git history) line by line, applies the detection rules and
collects :class:`Finding` objects. The engine is deliberately dependency
free so it can be vendored into CI images without extra layers.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Sequence

from .entropy import shannon_entropy
from .rules import BUILTIN_RULES, SEVERITY_ORDER, Rule

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
        "site-packages",
    }
)

DEFAULT_MAX_FILE_SIZE = 1024 * 1024  # 1 MiB
_BINARY_PROBE_BYTES = 8192


@dataclass(frozen=True)
class Finding:
    """A single secret found at a specific location."""

    path: str
    line_number: int
    rule_id: str
    description: str
    severity: str
    secret: str

    @property
    def redacted(self) -> str:
        """Secret preview that never fully prints the value itself."""
        s = self.secret
        if len(s) <= 10:
            return f"{s[:2]}{'*' * 6} ({len(s)} chars)"
        return f"{s[:4]}{'*' * 6}{s[-4:]} ({len(s)} chars)"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line_number,
            "rule_id": self.rule_id,
            "description": self.description,
            "severity": self.severity,
            "secret_preview": self.redacted,
        }


@dataclass
class AllowList:
    """Rules or path globs that should never be reported."""

    rules: frozenset = frozenset()
    paths: tuple = ()

    def allows(self, path: str, rule_id: str) -> bool:
        if rule_id in self.rules:
            return True
        return any(fnmatch.fnmatch(path, pattern) for pattern in self.paths)


class SecretScanner:
    """Applies detection rules to files, strings and git history."""

    def __init__(
        self,
        rules: Optional[Sequence[Rule]] = None,
        allow_list: Optional[AllowList] = None,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        min_severity: Optional[str] = None,
    ) -> None:
        self.rules = tuple(rules) if rules is not None else BUILTIN_RULES
        self.allow_list = allow_list or AllowList()
        self.max_file_size = max_file_size
        self.min_severity = min_severity
        self.files_scanned = 0

    # ------------------------------------------------------------------ line

    def scan_line(self, line: str, path: str, line_number: int) -> Iterator[Finding]:
        """Apply every rule to a single line, yielding findings."""
        covered: list = []  # (start, end) spans already claimed by a rule
        for rule in self.rules:
            if self.min_severity and SEVERITY_ORDER[rule.severity] < SEVERITY_ORDER[self.min_severity]:
                continue
            for match in rule.regex.finditer(line):
                secret = match.group(1)
                start, end = match.span(1)
                if any(s <= start < e or s < end <= e for s, e in covered):
                    continue  # a higher-priority rule already owns this span
                if rule.entropy_min and shannon_entropy(secret) < rule.entropy_min:
                    continue
                if self.allow_list.allows(path, rule.rule_id):
                    continue
                covered.append((start, end))
                yield Finding(
                    path=path,
                    line_number=line_number,
                    rule_id=rule.rule_id,
                    description=rule.description,
                    severity=rule.severity,
                    secret=secret,
                )

    # ------------------------------------------------------------------ text

    def scan_text(self, text: str, origin: str = "<memory>") -> Iterator[Finding]:
        for index, line in enumerate(text.splitlines(), start=1):
            yield from self.scan_line(line, origin, index)

    # ------------------------------------------------------------------ files

    def scan_file(self, path: Path) -> Iterator[Finding]:
        try:
            if path.stat().st_size > self.max_file_size:
                return
            data = path.read_bytes()
        except OSError:
            return
        self.files_scanned += 1
        if b"\0" in data[:_BINARY_PROBE_BYTES]:
            return  # binary file
        text = data.decode("utf-8", errors="replace")
        yield from self.scan_text(text, origin=str(path))

    def scan_paths(self, paths: Sequence[str]) -> Iterator[Finding]:
        for raw in paths:
            root = Path(raw)
            if root.is_file():
                yield from self.scan_file(root)
                continue
            if not root.exists():
                raise FileNotFoundError(f"path not found: {raw}")
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    candidate = Path(dirpath) / name
                    if candidate.is_symlink():
                        continue
                    yield from self.scan_file(candidate)

    # ------------------------------------------------------------------ git

    def scan_git(self, history_depth: Optional[int] = None) -> Iterator[Finding]:
        """Scan tracked files plus the history reachable from ``git log --all``."""
        yield from self._scan_git_tracked()
        yield from self._scan_git_history(history_depth)

    def _scan_git_tracked(self) -> Iterator[Finding]:
        try:
            proc = subprocess.run(
                ["git", "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError):
            return
        names = [n for n in proc.stdout.decode("utf-8", errors="replace").split("\0") if n]
        for name in names:
            yield from self.scan_file(Path(name))

    def _scan_git_history(self, depth: Optional[int]) -> Iterator[Finding]:
        cmd = ["git", "log", "-p", "--all", "--no-color", "--no-merges", "-U0"]
        if depth:
            cmd.append(f"--max-count={depth}")
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            return
        assert proc.stdout is not None
        current_path = "<history>"
        line_no = 0
        diff_header = re.compile(r"^diff --git a/(.*) b/(.*)$")
        hunk_header = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            m = diff_header.match(line)
            if m:
                current_path = m.group(2)
                line_no = 0
                continue
            if line.startswith("+++ "):
                target = line[4:]
                if target.startswith("b/"):
                    target = target[2:]
                if target != "/dev/null":
                    current_path = target
                continue
            m = hunk_header.match(line)
            if m:
                line_no = int(m.group(1))
                continue
            if line.startswith("+"):
                for finding in self.scan_line(line[1:], current_path, line_no):
                    yield finding
                line_no += 1
            elif not line.startswith("-"):
                line_no += 1
        proc.wait()