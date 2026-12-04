#!/usr/bin/env python3
"""Generate the SecOC-lite AES-128 group key.

    python3 secoc/keygen.py --out secoc/secoc.key [--force]
"""

import argparse
import os
import sys

if __package__ in (None, ""):  # run as a script: the project root comes before secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secoc._common import DEFAULT_KEY_PATH  # noqa: E402
from secoc.secoc import generate_key  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Generate the SecOC-lite key (hex, mode 600).")
    parser.add_argument("--out", default=str(DEFAULT_KEY_PATH), help="output file")
    parser.add_argument("--force", action="store_true", help="overwrite an existing key")
    args = parser.parse_args(argv)

    try:
        generate_key(args.out, force=args.force)
    except FileExistsError:
        print(f"[SecOC] {args.out} already exists. Use --force to overwrite.", file=sys.stderr)
        return 1

    print(f"[SecOC] Key generated at {args.out} (mode 600).")
    print("[SecOC] WARNING: every node (tx_adapter and rx_gateway) must use the SAME key file.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
