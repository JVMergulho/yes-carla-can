#!/usr/bin/env python3
"""RX gateway do SecOC-lite: ``vcan0`` ⇄ ``vcan_car``.

* ``vcan0 → vcan_car``: repassa IDs protegidos **só se autênticos**, já sem FV/MAC e
  com o DLC original do DBC; repassa IDs do DBC não protegidos; descarta IDs fora do
  DBC (o que, de quebra, impede o ``KeyError`` do ``CAN_Network.recv_msg()``).
* ``vcan_car → vcan0``: repassa a telemetria dos sensores do CARLA client, para que
  ``candump vcan0`` e o IDS continuem vendo o tráfego completo.

Mostra um painel no terminal (aceitos/rejeitados por ID e motivo, alerta de ataque).
No AUTOSAR, as falhas de verificação do SecOC alimentam o IdsM (Intrusion Detection
System Manager); aqui o painel e o ``--log-csv`` fazem esse papel.

    python3 secoc/rx_gateway.py --key secoc/secoc.key --bus vcan0 --car vcan_car
"""

import argparse
import csv
import os
import signal
import sys
import threading
import time
from collections import Counter, defaultdict, deque

if __package__ in (None, ""):  # executado como script: a raiz do projeto vem antes de secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import can  # noqa: E402

from secoc._common import add_common_args, open_bus  # noqa: E402
from secoc.secoc import (  # noqa: E402
    DEFAULT_TOLERANCE_MS,
    SecOC,
    Verdict,
    load_dbc,
    load_key,
    protected_ids_from_dbc,
)

# Vereditos do gateway além dos do SecOC
UNKNOWN_ID = "unknown_id"      # ID fora do DBC: descartado
PASSTHROUGH = "passthrough"    # modo sem defesa: repassado como chegou
FORWARDED = {Verdict.ACCEPTED, Verdict.NOT_PROTECTED, PASSTHROUGH}


class GatewayStats:
    """Contadores do gateway + janela deslizante de rejeições para o alerta."""

    def __init__(self, alert_window_s: float = 2.0):
        self.alert_window_s = alert_window_s
        self.lock = threading.Lock()
        self.by_verdict = Counter()
        self.by_id = defaultdict(Counter)       # id -> veredito -> n
        self.car_to_bus = 0
        self._recent = deque()                  # (t_monotonic, id) das rejeições

    def record(self, can_id: int, verdict: str) -> None:
        with self.lock:
            self.by_verdict[verdict] += 1
            self.by_id[can_id][verdict] += 1
            if verdict in Verdict.REJECTIONS:
                self._recent.append((time.monotonic(), can_id))

    def recent_rejections(self) -> Counter:
        cutoff = time.monotonic() - self.alert_window_s
        with self.lock:
            while self._recent and self._recent[0][0] < cutoff:
                self._recent.popleft()
            return Counter(can_id for _, can_id in self._recent)


class RxGateway:
    def __init__(self, bus, car, secoc: SecOC, db, passthrough: bool = False,
                 on_result=None, log_csv=None, alert_window_s: float = 2.0):
        self.bus = bus
        self.car = car
        self.secoc = secoc
        self.passthrough = passthrough
        self.on_result = on_result
        self.lengths = {m.frame_id: m.length for m in db.messages}
        self.names = {m.frame_id: m.name for m in db.messages}
        self.stats = GatewayStats(alert_window_s)
        self._stop = threading.Event()
        self._threads = []
        self._log_fh = None
        self._log = None
        if log_csv:
            self._log_fh = open(log_csv, "w", newline="")
            self._log = csv.writer(self._log_fh)
            self._log.writerow(["timestamp", "can_id", "dlc", "verdict"])

    # -- política vcan0 -> vcan_car -------------------------------------

    def decide(self, msg: can.Message):
        """Devolve (veredito, frame a repassar ou None)."""
        can_id = msg.arbitration_id
        if self.passthrough:
            return PASSTHROUGH, msg
        if can_id not in self.lengths:
            return UNKNOWN_ID, None
        result = self.secoc.verify(can_id, msg.data, msg.timestamp)
        if result.verdict == Verdict.NOT_PROTECTED:
            return result.verdict, msg
        if result.verdict != Verdict.ACCEPTED:
            return result.verdict, None
        return result.verdict, can.Message(
            arbitration_id=can_id,
            is_extended_id=msg.is_extended_id,
            data=result.payload[: self.lengths[can_id]],
        )

    def handle_bus_frame(self, msg: can.Message) -> str:
        if msg.is_error_frame or msg.is_remote_frame:
            return "ignored"
        verdict, out = self.decide(msg)
        if out is not None:
            try:
                self.car.send(out)
            except can.CanError as exc:
                print(f"[rx_gateway] erro ao enviar para o carro: {exc}", file=sys.stderr)
        self.stats.record(msg.arbitration_id, verdict)
        if self._log is not None:
            self._log.writerow([f"{msg.timestamp:.6f}", f"0x{msg.arbitration_id:03X}", msg.dlc, verdict])
        if self.on_result is not None:
            self.on_result(msg, verdict)
        return verdict

    # -- vcan_car -> vcan0 (telemetria) ---------------------------------

    def handle_car_frame(self, msg: can.Message) -> None:
        if msg.is_error_frame or msg.is_remote_frame:
            return
        try:
            self.bus.send(msg)
        except can.CanError as exc:
            print(f"[rx_gateway] erro ao enviar telemetria: {exc}", file=sys.stderr)
            return
        with self.stats.lock:
            self.stats.car_to_bus += 1

    # -- threads ----------------------------------------------------------

    def _loop(self, source, handler) -> None:
        while not self._stop.is_set():
            try:
                msg = source.recv(timeout=0.2)
            except can.CanOperationError:
                if self._stop.is_set():
                    break
                raise
            if msg is not None:
                handler(msg)

    def start(self) -> "RxGateway":
        for name, src, handler in (("bus->car", self.bus, self.handle_bus_frame),
                                   ("car->bus", self.car, self.handle_car_frame)):
            t = threading.Thread(target=self._loop, args=(src, handler), name=name, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None
            self._log = None

    def alive(self) -> bool:
        return all(t.is_alive() for t in self._threads)

    # -- painel -----------------------------------------------------------

    def name(self, can_id: int) -> str:
        return self.names.get(can_id, "?")

    def dashboard_lines(self):
        R, G, Y, C, D, X = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[2m", "\033[0m"
        sep = D + "─" * 72 + X
        recent = self.stats.recent_rejections()
        with self.stats.lock:
            by_verdict = dict(self.stats.by_verdict)
            by_id = {i: dict(c) for i, c in self.stats.by_id.items()}
            car_to_bus = self.stats.car_to_bus

        mode = f"{R}PASSTHROUGH (sem defesa){X}" if self.passthrough else f"{G}SecOC ativo{X}"
        lines = [sep, f" SecOC-lite RX gateway   modo: {mode}   tolerância: {self.secoc.tolerance_ms} ms", sep]
        lines.append(f" {'ID':<6}{'mensagem':<21}{'aceitos':>9}{'malformed':>11}{'auth_fail':>11}{'replay':>9}")
        for can_id in sorted(i for i in by_id if i in self.secoc.protected_ids or self.passthrough):
            c = by_id[can_id]
            ok = c.get(Verdict.ACCEPTED, 0) + c.get(PASSTHROUGH, 0)
            mal, auth, rep = (c.get(v, 0) for v in Verdict.REJECTIONS)
            color = R if (mal or auth or rep) else ""
            lines.append(f" {color}0x{can_id:03X} {self.name(can_id):<21}{ok:>9}{mal:>11}{auth:>11}{rep:>9}{X}")
        rejected = sum(by_verdict.get(v, 0) for v in Verdict.REJECTIONS)
        lines.append(sep)
        lines.append(
            f" aceitos: {G}{by_verdict.get(Verdict.ACCEPTED, 0)}{X}   "
            f"não protegidos: {by_verdict.get(Verdict.NOT_PROTECTED, 0)}   "
            f"rejeitados: {R if rejected else ''}{rejected}{X} "
            f"(malformed {by_verdict.get(Verdict.MALFORMED, 0)}, "
            f"auth_failed {by_verdict.get(Verdict.AUTH_FAILED, 0)}, "
            f"replay {by_verdict.get(Verdict.REPLAY, 0)})"
        )
        unknown = {i: c[UNKNOWN_ID] for i, c in by_id.items() if c.get(UNKNOWN_ID)}
        unknown_str = ", ".join(f"0x{i:03X}={n}" for i, n in sorted(unknown.items())) or "-"
        lines.append(f" fora do DBC (descartados): {Y if unknown else ''}{unknown_str}{X}")
        lines.append(f" telemetria vcan_car -> vcan0: {C}{car_to_bus}{X}")
        lines.append(sep)
        if recent:
            for can_id, n in recent.most_common(3):
                lines.append(f" {R}[SecOC] ALERTA: {n} frames rejeitados em 0x{can_id:03X} "
                             f"({self.name(can_id)}) nos últimos {self.stats.alert_window_s:g} s{X}")
        else:
            lines.append(f" {G}[SecOC] nenhuma rejeição nos últimos {self.stats.alert_window_s:g} s{X}")
        lines.append(sep)
        return lines


class Dashboard:
    """Reescreve o mesmo bloco do terminal (como o intrusion_detection_module)."""

    def __init__(self, stream=sys.stdout):
        self.stream = stream
        self._lines = 0

    def render(self, lines) -> None:
        out = []
        if self._lines:
            out.append(f"\033[{self._lines}A")
        for line in lines:
            out.append("\033[2K" + line + "\n")
        extra = self._lines - len(lines)
        for _ in range(max(0, extra)):
            out.append("\033[2K\n")
        if extra > 0:
            out.append(f"\033[{extra}A")
        self.stream.write("".join(out))
        self.stream.flush()
        self._lines = len(lines)


def write_panel(path, lines) -> None:
    """Grava o painel de forma atômica (o leitor nunca vê um arquivo pela metade)."""
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(tmp, path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SecOC-lite RX gateway (vcan0 <-> vcan_car)")
    add_common_args(parser)
    parser.add_argument("--bus", default="vcan0", help="barramento compartilhado (padrão: vcan0)")
    parser.add_argument("--car", default="vcan_car", help="barramento privado do receptor (padrão: vcan_car)")
    parser.add_argument("--tolerance-ms", type=int, default=DEFAULT_TOLERANCE_MS,
                        help=f"janela de freshness em ms, < 128 (padrão: {DEFAULT_TOLERANCE_MS})")
    parser.add_argument("--alert-window", type=float, default=2.0, help="janela do alerta em s (padrão: 2)")
    parser.add_argument("--log-csv", default=None, help="grava uma linha por frame (timestamp, ID, veredito)")
    parser.add_argument("--no-dashboard", action="store_true",
                        help="não desenha o painel; imprime um resumo a cada 10 s (útil em logs)")
    parser.add_argument("--panel-file", default=None,
                        help="grava o painel neste arquivo a cada 0,5 s (veja secoc/panel.py)")
    args = parser.parse_args(argv)

    db = load_dbc(args.dbc)
    protected = protected_ids_from_dbc(db)
    key = bytes(16) if args.passthrough else load_key(args.key)
    secoc = SecOC(key, protected, tolerance_ms=args.tolerance_ms)

    bus = open_bus(args.interface, args.bus, thread_safe=True)
    car = open_bus(args.interface, args.car, thread_safe=True)
    gw = RxGateway(bus, car, secoc, db, passthrough=args.passthrough,
                   log_csv=args.log_csv, alert_window_s=args.alert_window)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    print(f"[rx_gateway] {args.bus} <-> {args.car} | modo: "
          f"{'PASSTHROUGH (sem defesa)' if args.passthrough else 'SecOC'}", flush=True)
    gw.start()
    dash = Dashboard()
    last_summary = time.monotonic()
    try:
        while not stop.is_set() and gw.alive():
            if args.no_dashboard:
                if time.monotonic() - last_summary >= 10:
                    last_summary = time.monotonic()
                    with gw.stats.lock:
                        summary = dict(gw.stats.by_verdict)
                    print(f"[rx_gateway] {summary}", flush=True)
                    for can_id, n in gw.stats.recent_rejections().most_common(3):
                        print(f"[SecOC] ALERTA: {n} frames rejeitados em 0x{can_id:03X} "
                              f"nos últimos {args.alert_window:g} s", flush=True)
            else:
                dash.render(gw.dashboard_lines())
            if args.panel_file:
                write_panel(args.panel_file, gw.dashboard_lines())
            stop.wait(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        gw.stop()
        bus.shutdown()
        car.shutdown()
        with gw.stats.lock:
            print(f"[rx_gateway] encerrado: {dict(gw.stats.by_verdict)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
