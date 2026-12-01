#!/usr/bin/env python3
"""Mostra o painel do rx_gateway que está rodando em background (iniciado pelo up_secure.sh).

    python3 secoc/panel.py [--file secoc/logs/rx_gateway.panel]
"""

import argparse
import os
import sys
import time

if __package__ in (None, ""):  # executado como script: a raiz do projeto vem antes de secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secoc._common import SECOC_DIR  # noqa: E402
from secoc.rx_gateway import Dashboard  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Painel do SecOC-lite RX gateway")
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
                    lines.append(f"\033[93m (painel parado há {age:.0f} s: o rx_gateway está rodando?)\033[0m")
            except FileNotFoundError:
                lines = [f"aguardando {args.file} (inicie o secoc/scripts/up_secure.sh)..."]
            dash.render(lines)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
