"""Allow `python -m reconspider ...`."""

import sys

from .cli import main

sys.exit(main())
