#!/usr/bin/env python3
"""Show the rx_gateway panel running in the background (started by up_secure.sh).

    python3 secoc/panel.py [--file secoc/logs/rx_gateway.panel]
"""

import argparse
import os
import sys
import time

if __package__ in (None, ""):  # run as a script: the project root comes before secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secoc._common import SECOC_DIR  # noqa: E402
from secoc.rx_gateway import Dashboard  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SecOC-lite RX gateway panel")
    parser.add_argument("--file", default=str(SECOC_DIR / "logs" / "rx_gateway.panel"))
    parser.add_argument("--interval", type=float, default=0.5)
    args = parser.parse_args(argv)

    dash = Dashboard()
    try:
        while True:
            try:
                with open(args.file, encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
                age = time.time() - os.path.getmtime(args.file)
                if age > 3:
                    lines.append(f"\033[93m (panel stalled for {age:.0f} s: is rx_gateway running?)\033[0m")
            except FileNotFoundError:
                lines = [f"waiting for {args.file} (start secoc/scripts/up_secure.sh)..."]
            dash.render(lines)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
