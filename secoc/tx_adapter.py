#!/usr/bin/env python3
"""TX adapter do SecOC-lite: ``vcan_ecu`` → [assina] → ``vcan0``.

Lê o barramento privado do emissor (onde roda o ``vehicle_controls_module.py``),
protege os IDs de atuação (frame de 8 bytes com FV + MAC) e publica no barramento
compartilhado. Os demais IDs passam inalterados.

    python3 secoc/tx_adapter.py --key secoc/secoc.key --src vcan_ecu --dst vcan0
"""

import argparse
import os
import signal
import sys
import threading
import time
from collections import Counter

if __package__ in (None, ""):  # executado como script: a raiz do projeto vem antes de secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import can  # noqa: E402

from secoc._common import add_common_args, open_bus  # noqa: E402
from secoc.secoc import SecOC, load_dbc, load_key, protected_ids_from_dbc  # noqa: E402


class TxAdapter:
    """Repassa ``src`` → ``dst`` protegendo os IDs de ``secoc.protected_ids``.

    Com ``passthrough=True`` repassa tudo inalterado (mesma topologia, sem defesa).
    ``on_forward(original, sent)`` é chamado após cada envio (usado pela avaliação).
    """

    def __init__(self, src, dst, secoc: SecOC, passthrough: bool = False, on_forward=None):
        self.src = src
        self.dst = dst
        self.secoc = secoc
        self.passthrough = passthrough
        self.on_forward = on_forward
        self.counters = Counter()  # "protected" / "forwarded" / "errors"
        self._stop = threading.Event()
        self._thread = None

    def transform(self, msg: can.Message) -> can.Message:
        if self.passthrough or not self.secoc.is_protected(msg.arbitration_id):
            self.counters["forwarded"] += 1
            return msg
        self.counters["protected"] += 1
        return can.Message(
            arbitration_id=msg.arbitration_id,
            is_extended_id=msg.is_extended_id,
            data=self.secoc.protect(msg.arbitration_id, msg.data),
        )

    def handle(self, msg: can.Message) -> None:
        if msg.is_error_frame or msg.is_remote_frame:
            return
        try:
            out = self.transform(msg)
            self.dst.send(out)
        except (can.CanError, ValueError) as exc:
            self.counters["errors"] += 1
            print(f"[tx_adapter] erro ao repassar 0x{msg.arbitration_id:X}: {exc}", file=sys.stderr)
            return
        if self.on_forward is not None:
            self.on_forward(msg, out)

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                msg = self.src.recv(timeout=0.2)
            except can.CanOperationError:
                if self._stop.is_set():
                    break
                raise
            if msg is not None:
                self.handle(msg)

    def start(self) -> "TxAdapter":
        self._thread = threading.Thread(target=self.run, name="tx_adapter", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SecOC-lite TX adapter (vcan_ecu -> vcan0)")
    add_common_args(parser)
    parser.add_argument("--src", default="vcan_ecu", help="barramento privado do emissor (padrão: vcan_ecu)")
    parser.add_argument("--dst", default="vcan0", help="barramento compartilhado (padrão: vcan0)")
    args = parser.parse_args(argv)

    db = load_dbc(args.dbc)
    protected = protected_ids_from_dbc(db)
    key = bytes(16) if args.passthrough else load_key(args.key)
    secoc = SecOC(key, protected)

    src = open_bus(args.interface, args.src)
    dst = open_bus(args.interface, args.dst)
    adapter = TxAdapter(src, dst, secoc, passthrough=args.passthrough)

    mode = "PASSTHROUGH (sem defesa)" if args.passthrough else "SecOC"
    ids = " ".join(f"0x{i:03X}" for i in sorted(protected))
    print(f"[tx_adapter] {args.src} -> {args.dst} | modo: {mode} | IDs protegidos: {ids}", flush=True)

    signal.signal(signal.SIGTERM, lambda *_: adapter._stop.set())
    adapter.start()
    last = time.monotonic()
    try:
        while adapter._thread.is_alive():
            adapter._thread.join(timeout=0.5)
            if time.monotonic() - last >= 10:
                last = time.monotonic()
                c = adapter.counters
                print(f"[tx_adapter] protegidos={c['protected']} repassados={c['forwarded']} "
                      f"erros={c['errors']}", flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        adapter.stop()
        src.shutdown()
        dst.shutdown()
        c = adapter.counters
        print(f"[tx_adapter] encerrado: protegidos={c['protected']} repassados={c['forwarded']} "
              f"erros={c['errors']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
