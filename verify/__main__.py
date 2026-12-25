"""Kept apart from cli.py: worker processes cannot import functions defined in __main__."""

import sys

from verify.cli import main

if __name__ == "__main__":
    sys.exit(main())
