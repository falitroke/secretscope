"""Allow ``python -m secretscope``."""

import sys

from .cli import main

sys.exit(main())