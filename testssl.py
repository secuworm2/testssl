#!/usr/bin/env python3
"""testssl.py - entry point. Usage: python testssl.py [options] <host[:port] | URL>"""
import os
import sys

if sys.version_info < (3, 8):
    sys.exit("testssl.py requires Python 3.8 or newer")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from testsslpy.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
