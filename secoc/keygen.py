#!/usr/bin/env python3
"""Gera a chave AES-128 de grupo do SecOC-lite.

    python3 secoc/keygen.py --out secoc/secoc.key [--force]
"""

import argparse
import os
import sys

if __package__ in (None, ""):  # executado como script: a raiz do projeto vem antes de secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secoc._common import DEFAULT_KEY_PATH  # noqa: E402
from secoc.secoc import generate_key  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gera a chave do SecOC-lite (hex, permissão 600).")
    parser.add_argument("--out", default=str(DEFAULT_KEY_PATH), help="arquivo de saída")
    parser.add_argument("--force", action="store_true", help="sobrescreve uma chave existente")
    args = parser.parse_args(argv)

    try:
        generate_key(args.out, force=args.force)
    except FileExistsError:
        print(f"[SecOC] {args.out} já existe. Use --force para sobrescrever.", file=sys.stderr)
        return 1

    print(f"[SecOC] Chave gerada em {args.out} (permissão 600).")
    print("[SecOC] AVISO: todos os nós (tx_adapter e rx_gateway) precisam usar o MESMO arquivo de chave.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
