"""Utilidades compartilhadas pelos scripts do plugin (caminhos, CLI, barramentos)."""

import os
from pathlib import Path

SECOC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SECOC_DIR.parent
DEFAULT_KEY_PATH = SECOC_DIR / "secoc.key"
DEFAULT_DBC_PATH = PROJECT_ROOT / "data" / "carla.dbc"


def open_bus(interface: str, channel: str, thread_safe: bool = False):
    """Abre um barramento python-can. ``receive_own_messages`` fica False (padrão)
    para que um nó nunca releia o que ele mesmo publicou (evita loops)."""
    import can

    cls = can.ThreadSafeBus if thread_safe else can.Bus
    return cls(interface=interface, channel=channel, receive_own_messages=False)


def add_common_args(parser) -> None:
    parser.add_argument("--key", default=str(DEFAULT_KEY_PATH),
                        help=f"arquivo da chave (padrão: {os.path.relpath(DEFAULT_KEY_PATH)})")
    parser.add_argument("--dbc", default=str(DEFAULT_DBC_PATH),
                        help=f"DBC (padrão: {os.path.relpath(DEFAULT_DBC_PATH)})")
    parser.add_argument("--interface", default="socketcan", choices=("socketcan", "virtual"),
                        help="interface python-can (padrão: socketcan)")
    parser.add_argument("--passthrough", action="store_true",
                        help="desliga a criptografia mas mantém a topologia (baseline sem defesa)")
