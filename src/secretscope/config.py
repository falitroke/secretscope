"""Configuration file support.

SecretScope reads an optional ``.secretscope.ini`` (or a file passed with
``--config``) from the current directory. Everything can also be provided
on the command line; CLI flags always win over the config file.
"""

from __future__ import annotations

import configparser
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

DEFAULT_CONFIG_NAMES = (".secretscope.ini", "secretscope.ini")


@dataclass
class Settings:
    """Resolved scanner settings."""

    max_file_size: int = 1024 * 1024
    allow_rules: List[str] = field(default_factory=list)
    allow_paths: List[str] = field(default_factory=list)
    min_severity: Optional[str] = None
    format: str = "table"


def _split_list(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def load_settings(config_path: Optional[str] = None, start: Optional[Path] = None) -> Settings:
    """Load settings from an explicit path or the first default name found."""
    settings = Settings()
    path: Optional[Path] = None
    if config_path:
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"config file not found: {config_path}")
    else:
        base = start or Path.cwd()
        for name in DEFAULT_CONFIG_NAMES:
            candidate = base / name
            if candidate.is_file():
                path = candidate
                break
    if path is None:
        return settings

    parser = configparser.ConfigParser()
    parser.read(path, encoding="utf-8")

    if parser.has_section("scan"):
        if parser.has_option("scan", "max_file_size"):
            settings.max_file_size = parser.getint("scan", "max_file_size")
        if parser.has_option("scan", "min_severity"):
            settings.min_severity = parser.get("scan", "min_severity").lower()
        if parser.has_option("scan", "format"):
            settings.format = parser.get("scan", "format").lower()
    if parser.has_section("allowlist"):
        if parser.has_option("allowlist", "rules"):
            settings.allow_rules = _split_list(parser.get("allowlist", "rules"))
        if parser.has_option("allowlist", "paths"):
            settings.allow_paths = _split_list(parser.get("allowlist", "paths"))
    return settings