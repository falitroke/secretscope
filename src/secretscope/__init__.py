"""SecretScope: a fast, zero-dependency secret scanner."""

__version__ = "0.1.0"

from .rules import BUILTIN_RULES, Rule
from .scanner import AllowList, Finding, SecretScanner

__all__ = ["BUILTIN_RULES", "Rule", "AllowList", "Finding", "SecretScanner", "__version__"]