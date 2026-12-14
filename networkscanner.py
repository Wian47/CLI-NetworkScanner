#!/usr/bin/env python3
"""Entrypoint shim for NetworkScan Pro v2."""

import sys

from netscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
