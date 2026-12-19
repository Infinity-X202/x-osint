"""Compatibility entry point: `python x_osint.py` still works and opens X OSINT PRO.

The program now lives in the `xosint` package. Prefer `bash start.sh`.
"""
import sys

from xosint.cli import main

if __name__ == "__main__":
    sys.exit(main())
