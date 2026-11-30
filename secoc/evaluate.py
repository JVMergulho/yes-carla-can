#!/usr/bin/env python3
"""Avaliação do SecOC-lite sem CARLA.

Reproduz a topologia do plugin com a interface ``virtual`` do python-can (canais
``ecu``, ``bus``, ``car``) ou, com ``--interface socketcan``, nas interfaces reais
(``vcan_ecu``, ``vcan0``, ``vcan_car``; atacante em ``vcan1`` via cangw). Usa as
mesmas classes ``TxAdapter``/``RxGateway`` dos processos reais.

    ecu: emissor legítimo ─► [TxAdapter] ─► bus ◄─ atacante
                                            │
    car: receptor ◄──────── [RxGateway] ◄───┘

Cada cenário roda com ``--passthrough`` (sem defesa, mesma topologia) e com SecOC.

    python secoc/evaluate.py --interface virtual --duration 10 --seed 1
"""

import argparse
import csv
import json
import os
import platform
import random
import statistics
import sys
import threading
import time
import timeit
from collections import Counter, defaultdict, deque

if __package__ in (None, ""):  # executado como script: a raiz do projeto vem antes de secoc/
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import can  # noqa: E402

# reaproveita o mapeamento de engenharia reversa do módulo de ataques (não importa can_network)
from attacks.reverse_engineering import FEATURE_CAN_ID_PAYLOAD_MAPPER  # noqa: E402
from secoc._common import DEFAULT_DBC_PATH, SECOC_DIR, open_bus  # noqa: E402
from secoc.rx_gateway import FORWARDED, RxGateway  # noqa: E402
from secoc.secoc import KEY_LEN, SecOC, Verdict, load_dbc, load_key, protected_ids_from_dbc  # noqa: E402
from secoc.tx_adapter import TxAdapter  # noqa: E402

SCENARIOS = ("none", "spoofing", "fuzzy", "forgery", "replay", "replay_fast")
MODES = ("passthrough", "secoc")
HAND_BRAKE_ID = FEATURE_CAN_ID_PAYLOAD_MAPPER["hand_brake"]["id"]   # 0x604
WARMUP_S = 0.5
REPLAY_CAPTURE_FRACTION = 0.3   # fração inicial do cenário replay em que o motorista puxa o freio
REPLAY_FAST_DELAY_S = 0.020     # variante: reenvio 20 ms depois (< tolerância de 100 ms)
ATTACK_PERIOD_S = 0.001         # 1 ms, igual ao Experimento #1
CAN_BITRATE = 500_000           # para estimar a ocupação do barramento

# Valores do motorista (dirigindo, sem freio de mão)
DRIVER_SIGNALS = {
    "THROTTLE": 128, "BRAKE": 0, "STEER": 127, "REVERSE": 0, "HAND_BRAKE": 0,
    "AUTOPILOT": 0, "MANUAL_TRANSMISSION": 0, "GEAR": 1,
}

SCENARIO_DESCRIPTIONS = {
    "none": "sem ataque (latência e carga do barramento)",
    "spoofing": "hand_brake 0x604#01 a cada 1 ms (Experimento #1)",
    "fuzzy": "payloads conhecidos aleatórios, intervalo U(0.5, 1.0) s",
    "forgery": "0x604 com 8 bytes: payload 01 + FV/MAC aleatórios (sem a chave)",
    "replay": "frames legítimos de HAND_BRAKE=1 capturados e reenviados em rajada",
    "replay_fast": "cada frame legítimo reenviado 20 ms depois (< janela)",
}


def can_frame_bits(dlc: int) -> int:
    """Bits de um frame Classical CAN 11-bit sem bit stuffing (SOF..EOF + IFS)."""
    return 47 + 8 * dlc


# ---------------------------------------------------------------------------
# Barramentos
# ---------------------------------------------------------------------------

class Channels:
    """Nomes de canal por interface. Na ``virtual`` cada execução usa canais novos."""

    def __init__(self, interface: str, run_id: int):
        self.interface = interface
        if interface == "virtual":
            self.ecu, self.bus, self.car = (f"{n}-{run_id}" for n in ("ecu", "bus", "car"))
            self.attacker = self.bus                       # o atacante escreve direto no bus
            self.attacker_label = f"{self.bus}|attacker"   # rótulo do canal de entrada
        else:
            self.ecu, self.bus, self.car = "vcan_ecu", "vcan0", "vcan_car"
            self.attacker = "vcan1"                        # cangw vcan1 -> vcan0
            self.attacker_label = None

    def open_attacker(self):
        bus = open_bus(self.interface, self.attacker)
        if self.attacker_label:
            # O VirtualBus grava msg.channel = self.channel_id em cada cópia entregue
            # e roteia pela lista self.channel, que não muda. Assim os receptores
            # sabem por qual "porta" o frame entrou, sem olhar o conteúdo.
            bus.channel_id = self.attacker_label
        return bus

    def close_attacker(self, bus):
        if self.attacker_label:
            bus.channel_id = self.attacker  # restaura para o shutdown achar o canal
        bus.shutdown()


# ---------------------------------------------------------------------------
# Componentes
# ---------------------------------------------------------------------------

class Emitter(threading.Thread):
    """Motorista legítimo no canal ecu: mensagens de atuação nos períodos do DBC."""

    def __init__(self, bus, db, hand_brake_fn, stop):
        super().__init__(name="emitter", daemon=True)
        self.bus = bus
        self.hand_brake_fn = hand_brake_fn
        self.stop_evt = stop
        self.messages = [m for m in db.messages if m.name in DRIVER_SIGNALS and (m.cycle_time or 0) > 0]
        self.sent = Counter()
        self.send_times = defaultdict(deque)   # id -> horários de envio (latência)
        self.active_s = 0.0                    # tempo efetivo de emissão

    def _frame(self, m):
        value = self.hand_brake_fn() if m.name == "HAND_BRAKE" else DRIVER_SIGNALS[m.name]
        data = m.encode({m.signals[0].name: value})
        return can.Message(arbitration_id=m.frame_id, data=data, is_extended_id=False)

    def run(self):
        now = started = time.monotonic()
        due = {m.frame_id: now for m in self.messages}
        by_id = {m.frame_id: m for m in self.messages}
        while not self.stop_evt.is_set():
            now = time.monotonic()
            for can_id, t in due.items():
                if t <= now:
                    m = by_id[can_id]
                    self.send_times[can_id].append(time.time())
                    self.bus.send(self._frame(m))
                    self.sent[can_id] += 1
                    due[can_id] = t + m.cycle_time / 1000.0
            wait = min(due.values()) - time.monotonic()
            if wait > 0:
                self.stop_evt.wait(min(wait, 0.05))
        self.active_s = time.monotonic() - started


class Receiver(threading.Thread):
    """CARLA client simulado no canal car: registra HAND_BRAKE no tempo e a latência."""

    def __init__(self, bus, db, emitter, measure_latency, stop):
        super().__init__(name="receiver", daemon=True)
        self.bus = bus
        self.db = db
        self.emitter = emitter
        self.measure_latency = measure_latency
        self.stop_evt = stop
        self.hand_brake = []       # (timestamp, valor)
        self.latencies = []        # segundos
        self.received = 0

    def run(self):
        while not self.stop_evt.is_set():
            msg = self.bus.recv(timeout=0.1)
            if msg is None:
                continue
            self.received += 1
            if self.measure_latency:
                q = self.emitter.send_times.get(msg.arbitration_id)
                if q:
                    self.latencies.append(msg.timestamp - q.popleft())
            if msg.arbitration_id == HAND_BRAKE_ID:
                try:
                    value = self.db.decode_message(msg.arbitration_id, msg.data)["HAND_BRAKE_signal"]
                except Exception:
                    continue
                self.hand_brake.append((msg.timestamp, int(value)))


class Sniffer(threading.Thread):
    """``candump`` do canal bus: carga do barramento e captura para o replay."""

    def __init__(self, bus, attacker_label, capture_fn, stop):
        super().__init__(name="sniffer", daemon=True)
        self.bus = bus
        self.attacker_label = attacker_label
        self.capture_fn = capture_fn
        self.stop_evt = stop
        self.frames = Counter()
        self.data_bytes = Counter()
        self.bits = Counter()
        self.captured = []

    def run(self):
        while not self.stop_evt.is_set():
            msg = self.bus.recv(timeout=0.1)
            if msg is None:
                continue
            src = "attacker" if (self.attacker_label and msg.channel == self.attacker_label) else "legit"
            self.frames[src] += 1
            self.data_bytes[src] += msg.dlc
            self.bits[src] += can_frame_bits(msg.dlc)
            if src == "legit" and self.capture_fn(msg):
                self.captured.append(can.Message(arbitration_id=msg.arbitration_id,
                                                 data=bytes(msg.data), is_extended_id=False))


class Attacker(threading.Thread):
    def __init__(self, bus, scenario, rng, start_at, stop, sniffer, protected):
        super().__init__(name="attacker", daemon=True)
        self.bus = bus
        self.scenario = scenario
        self.rng = rng
        self.start_at = start_at
        self.stop_evt = stop
        self.sniffer = sniffer
        self.protected = protected
        self.sent = 0

    def _send(self, can_id, data):
        try:
            self.bus.send(can.Message(arbitration_id=can_id, data=data, is_extended_id=False))
            self.sent += 1
        except can.CanError:
            pass

    def run(self):
        if self.scenario == "none":
            return
        if self.scenario == "replay_fast":
            return self._replay_fast()
        if self.stop_evt.wait(max(0.0, self.start_at - time.monotonic())):
            return
        if self.scenario == "spoofing":
            f = FEATURE_CAN_ID_PAYLOAD_MAPPER["hand_brake"]
            while not self.stop_evt.is_set():
                self._send(f["id"], f["payload"])
                time.sleep(ATTACK_PERIOD_S)
        elif self.scenario == "fuzzy":
            keys = list(FEATURE_CAN_ID_PAYLOAD_MAPPER)
            while not self.stop_evt.is_set():
                f = FEATURE_CAN_ID_PAYLOAD_MAPPER[self.rng.choice(keys)]
                self._send(f["id"], f["payload"])
                self.stop_evt.wait(self.rng.uniform(0.5, 1.0))
        elif self.scenario == "forgery":
            while not self.stop_evt.is_set():
                tail = bytes(self.rng.getrandbits(8) for _ in range(4))
                self._send(HAND_BRAKE_ID, b"\x01\x00\x00\x00" + tail)
                time.sleep(ATTACK_PERIOD_S)
        elif self.scenario == "replay":
            frames = list(self.sniffer.captured)
            if not frames:
                return
            i = 0
            while not self.stop_evt.is_set():
                m = frames[i % len(frames)]
                self._send(m.arbitration_id, m.data)
                i += 1
                time.sleep(ATTACK_PERIOD_S)

    def _replay_fast(self):
        """Escuta o bus e reenvia cada frame legítimo protegido 20 ms depois."""
        pending = deque()
        while not self.stop_evt.is_set():
            msg = self.bus.recv(timeout=0.002)
            now = time.monotonic()
            if msg is not None and now >= self.start_at and msg.arbitration_id in self.protected:
                pending.append((now + REPLAY_FAST_DELAY_S, msg.arbitration_id, bytes(msg.data)))
            while pending and pending[0][0] <= now:
                _, can_id, data = pending.popleft()
                self._send(can_id, data)


# ---------------------------------------------------------------------------
# Uma execução (cenário × modo)
# ---------------------------------------------------------------------------

def fraction_time_hand_brake(samples, t_from, t_to):
    """Fração de [t_from, t_to] em que o receptor tinha HAND_BRAKE = 1."""
    if t_to <= t_from:
        return 0.0
    state = 0
    for t, v in samples:
        if t > t_from:
            break
        state = v
    on, t_prev = 0.0, t_from
    for t, v in samples:
        if t <= t_from:
            continue
        if t >= t_to:
            break
        if state:
            on += t - t_prev
        state, t_prev = v, t
    if state:
        on += t_to - t_prev
    return on / (t_to - t_from)


def percentile(values, p):
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def run_once(scenario, mode, args, db, protected, key, run_id, rng):
    ch = Channels(args.interface, run_id)
    passthrough = mode == "passthrough"
    stop = threading.Event()
    buses = []

    def bus_(channel, thread_safe=False):
        b = open_bus(args.interface, channel, thread_safe=thread_safe)
        buses.append(b)
        return b

    # nós da topologia
    tx = TxAdapter(bus_(ch.ecu), bus_(ch.bus), SecOC(key, protected), passthrough=passthrough)
    verdicts = {"legit": Counter(), "attacker": Counter()}

    def on_result(msg, verdict):
        if ch.attacker_label is None:
            verdicts["legit"][verdict] += 1   # socketcan: atribuição por contagem (abaixo)
        else:
            verdicts["attacker" if msg.channel == ch.attacker_label else "legit"][verdict] += 1

    rx = RxGateway(bus_(ch.bus, True), bus_(ch.car, True),
                   SecOC(key, protected, tolerance_ms=args.tolerance_ms), db,
                   passthrough=passthrough, on_result=on_result)

    t0 = time.monotonic()
    t_end = t0 + args.duration
    capture_until = t0 + args.duration * REPLAY_CAPTURE_FRACTION if scenario == "replay" else t0
    attack_start = (capture_until if scenario == "replay" else t0) + WARMUP_S

    def hand_brake_fn():
        return 1 if time.monotonic() < capture_until else 0

    def capture_fn(msg):
        return (scenario == "replay" and msg.arbitration_id == HAND_BRAKE_ID
                and time.monotonic() < capture_until)

    emitter = Emitter(bus_(ch.ecu), db, hand_brake_fn, stop)
    receiver = Receiver(bus_(ch.car), db, emitter, scenario == "none", stop)
    sniffer = Sniffer(bus_(ch.bus), ch.attacker_label, capture_fn, stop)
    atk_bus = ch.open_attacker()
    attacker = Attacker(atk_bus, scenario, rng, attack_start, stop, sniffer, protected)

    rx.start()
    tx.start()
    for th in (receiver, sniffer, emitter, attacker):
        th.start()

    wall0 = time.time() - (time.monotonic() - t0)      # t0 no relógio de época
    while time.monotonic() < t_end:
        time.sleep(0.05)
    stop.set()
    for th in (emitter, attacker):
        th.join(timeout=2)
    time.sleep(0.3)                                    # escoa o que está em trânsito
    for th in (receiver, sniffer):
        th.join(timeout=2)
    tx.stop()
    rx.stop()
    ch.close_attacker(atk_bus)
    for b in buses:
        b.shutdown()

    # --- métricas --------------------------------------------------------------
    legit_sent = sum(emitter.sent.values())
    atk_sent = attacker.sent
    legit_v, atk_v = verdicts["legit"], verdicts["attacker"]
    if ch.attacker_label is None:
        # socketcan: o gateway não sabe a porta de entrada; separa por contagem,
        # supondo que os frames legítimos são os aceitos (aproximação).
        n_total = sum(legit_v.values())
        fwd = sum(legit_v[v] for v in FORWARDED)
        legit_seen = min(legit_sent, n_total)
        atk_seen = n_total - legit_seen
        legit_fwd = min(fwd, legit_seen)
        atk_accepted = fwd - legit_fwd
        legit_rejected = legit_seen - legit_fwd
        rej = Counter({v: legit_v[v] for v in Verdict.REJECTIONS})
    else:
        atk_accepted = sum(atk_v[v] for v in FORWARDED)
        legit_rejected = sum(legit_v[v] for v in Verdict.REJECTIONS)
        legit_seen, atk_seen = sum(legit_v.values()), sum(atk_v.values())
        rej = Counter({v: atk_v[v] + legit_v[v] for v in Verdict.REJECTIONS})

    wall_attack_start = wall0 + (attack_start - t0)
    wall_end = wall0 + args.duration
    hb_frac = fraction_time_hand_brake(receiver.hand_brake, wall_attack_start, wall_end)
    elapsed = emitter.active_s or args.duration
    lat_ms = [x * 1000 for x in receiver.latencies]

    row = {
        "scenario": scenario,
        "mode": mode,
        "attacker_frames": atk_sent,
        "attacker_frames_at_gateway": atk_seen,
        "attacker_accepted": atk_accepted,
        "attacker_accepted_pct": round(100.0 * atk_accepted / atk_seen, 3) if atk_seen else None,
        "legit_frames": legit_seen,
        "legit_rejected": legit_rejected,
        "legit_rejected_pct": round(100.0 * legit_rejected / legit_seen, 4) if legit_seen else None,
        "hand_brake_on_pct": round(100.0 * hb_frac, 2),
        "rejected_malformed": rej[Verdict.MALFORMED],
        "rejected_auth_failed": rej[Verdict.AUTH_FAILED],
        "rejected_replay": rej[Verdict.REPLAY],
        "replay_captured": len(sniffer.captured) if scenario == "replay" else None,
        "latency_median_ms": round(statistics.median(lat_ms), 4) if lat_ms else None,
        "latency_p99_ms": round(percentile(lat_ms, 99), 4) if lat_ms else None,
        "latency_samples": len(lat_ms) if lat_ms else None,
        "bus_legit_frames_per_s": round(sniffer.frames["legit"] / elapsed, 2),
        "bus_legit_bytes_per_s": round(sniffer.data_bytes["legit"] / elapsed, 2),
        "bus_legit_load_pct_500k": round(100.0 * sniffer.bits["legit"] / elapsed / CAN_BITRATE, 4),
        "attribution": "channel" if ch.attacker_label else "count",
    }
    timeline = {"t": [t - wall_attack_start for t, _ in receiver.hand_brake],
                "v": [v for _, v in receiver.hand_brake]}
    return row, timeline


# ---------------------------------------------------------------------------
# Custo de protect/verify
# ---------------------------------------------------------------------------

def measure_costs(key, protected, number=20000):
    tx = SecOC(key, protected)
    rx = SecOC(key, protected)
    frame = tx.protect(HAND_BRAKE_ID, b"\x00")
    ts = time.time()
    protect_us = min(timeit.repeat(lambda: tx.protect(HAND_BRAKE_ID, b"\x00"),
                                   number=number, repeat=3)) / number * 1e6
    verify_us = min(timeit.repeat(lambda: rx.verify(HAND_BRAKE_ID, frame, ts),
                                  number=number, repeat=3)) / number * 1e6
    return {"protect_us": round(protect_us, 2), "verify_us": round(verify_us, 2),
            "iterations": number, "reference_mcu_us_tindell": 40}


# ---------------------------------------------------------------------------
# Saída
# ---------------------------------------------------------------------------

def fmt(v, suffix=""):
    return "-" if v is None else f"{v}{suffix}"


def print_tables(rows, costs, stream=sys.stdout):
    w = stream.write
    w("\n=== SecOC-lite: ataques × modo ===\n")
    hdr = (f"{'cenário':<12}{'modo':<13}{'frames atk':>11}{'atk aceitos':>13}"
           f"{'legít. rejeit.':>16}{'HB=1 (tempo)':>14}  rejeições (mal/auth/replay)\n")
    w(hdr)
    w("-" * (len(hdr) + 4) + "\n")
    for r in rows:
        if r["scenario"] == "none":
            continue
        w(f"{r['scenario']:<12}{r['mode']:<13}{r['attacker_frames_at_gateway']:>11}"
          f"{fmt(r['attacker_accepted_pct'], '%'):>13}{fmt(r['legit_rejected_pct'], '%'):>16}"
          f"{fmt(r['hand_brake_on_pct'], '%'):>14}  "
          f"{r['rejected_malformed']}/{r['rejected_auth_failed']}/{r['rejected_replay']}\n")

    w("\n=== Sem ataque: latência ecu→car e carga do bus ===\n")
    w(f"{'modo':<13}{'mediana':>10}{'p99':>10}{'amostras':>10}{'frames/s':>10}{'bytes/s':>10}{'ocup. 500k':>12}\n")
    for r in rows:
        if r["scenario"] != "none":
            continue
        w(f"{r['mode']:<13}{fmt(r['latency_median_ms'], ' ms'):>10}{fmt(r['latency_p99_ms'], ' ms'):>10}"
          f"{fmt(r['latency_samples']):>10}{r['bus_legit_frames_per_s']:>10}{r['bus_legit_bytes_per_s']:>10}"
          f"{fmt(r['bus_legit_load_pct_500k'], '%'):>12}\n")

    w(f"\n=== Custo (Python, {platform.machine()}) ===\n")
    w(f"protect: {costs['protect_us']} µs   verify: {costs['verify_us']} µs   "
      f"(Tindell cita ~{costs['reference_mcu_us_tindell']} µs numa MCU)\n")


def check_expectations(rows):
    """Checkpoint 4: com SecOC, 0% do atacante aceito e < 0,1% de legítimos rejeitados."""
    problems = []
    for r in rows:
        if r["mode"] != "secoc":
            continue
        if r["attacker_accepted"]:
            problems.append(f"{r['scenario']}: {r['attacker_accepted']} frames do atacante aceitos")
        if r["legit_rejected_pct"] is not None and r["legit_rejected_pct"] >= 0.1:
            problems.append(f"{r['scenario']}: {r['legit_rejected_pct']}% de legítimos rejeitados")
    return problems


def write_outputs(out_dir, rows, costs, meta, timelines, plot):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "results.csv"), "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    with open(os.path.join(out_dir, "results.json"), "w") as fh:
        json.dump({"meta": meta, "costs": costs, "scenarios": SCENARIO_DESCRIPTIONS, "results": rows},
                  fh, indent=2, ensure_ascii=False)
    written = ["results.csv", "results.json"]
    if plot and timelines:
        path = plot_hand_brake(out_dir, timelines, meta["duration_s"])
        if path:
            written.append(os.path.basename(path))
    return written


def plot_hand_brake(out_dir, timelines, duration):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[evaluate] matplotlib não encontrado: gráfico ignorado")
        return None
    scenarios = [s for s in ("spoofing", "replay", "forgery") if (s, "secoc") in timelines]
    if not scenarios:
        return None
    fig, axes = plt.subplots(len(scenarios), 1, figsize=(9, 2.3 * len(scenarios)), sharex=False, squeeze=False)
    colors = {"passthrough": "#c0392b", "secoc": "#1f6fb2"}
    labels = {"passthrough": "sem defesa (--passthrough)", "secoc": "com SecOC-lite"}
    for ax, sc in zip(axes[:, 0], scenarios):
        for mode in ("passthrough", "secoc"):
            tl = timelines.get((sc, mode))
            if not tl or not tl["t"]:
                continue
            t, v = [0.0] + tl["t"], [0] + tl["v"]
            pts = [(x, y) for x, y in zip(t, v) if x >= 0] or [(0.0, 0)]
            xs, ys = zip(*pts)
            ax.step(xs, ys, where="post", color=colors[mode],
                    label=labels[mode], linewidth=1.6 if mode == "secoc" else 1.0,
                    alpha=0.9)
        ax.set_ylim(-0.15, 1.15)
        ax.set_yticks([0, 1])
        ax.set_yticklabels(["solto", "puxado"])
        ax.set_title(f"HAND_BRAKE no receptor — {sc}: {SCENARIO_DESCRIPTIONS[sc]}", fontsize=9, loc="left")
        ax.grid(axis="x", alpha=0.3)
    axes[-1, 0].set_xlabel("tempo desde o início do ataque (s)")
    handles, labels_ = axes[0, 0].get_legend_handles_labels()
    fig.legend(handles, labels_, loc="upper center", ncol=2, fontsize=9, frameon=False)
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    path = os.path.join(out_dir, "hand_brake.png")
    fig.savefig(path, dpi=140)
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Avaliação do SecOC-lite sem CARLA")
    parser.add_argument("--interface", default="virtual", choices=("virtual", "socketcan"),
                        help="virtual (padrão, roda no Mac) ou socketcan (vcan_ecu/vcan0/vcan_car/vcan1)")
    parser.add_argument("--duration", type=float, default=10.0, help="segundos por cenário (padrão: 10)")
    parser.add_argument("--seed", type=int, default=1, help="semente do atacante (padrão: 1)")
    parser.add_argument("--out", default=str(SECOC_DIR / "results"), help="pasta de saída")
    parser.add_argument("--dbc", default=str(DEFAULT_DBC_PATH))
    parser.add_argument("--key", default=None, help="arquivo de chave (padrão: chave aleatória em memória)")
    parser.add_argument("--tolerance-ms", type=int, default=100)
    parser.add_argument("--scenarios", default=",".join(SCENARIOS),
                        help=f"lista separada por vírgula (padrão: {','.join(SCENARIOS)})")
    parser.add_argument("--modes", default=",".join(MODES), help="passthrough,secoc")
    parser.add_argument("--no-plot", action="store_true", help="não gera o gráfico")
    args = parser.parse_args(argv)

    scenarios = [s for s in args.scenarios.split(",") if s]
    modes = [m for m in args.modes.split(",") if m]
    bad = [s for s in scenarios if s not in SCENARIOS] + [m for m in modes if m not in MODES]
    if bad:
        parser.error(f"valores desconhecidos: {bad}")

    db = load_dbc(args.dbc)
    protected = protected_ids_from_dbc(db)
    key = load_key(args.key) if args.key else os.urandom(KEY_LEN)

    if args.interface == "socketcan":
        print("[evaluate] socketcan: requer vcan_ecu, vcan0, vcan_car e vcan1 (+cangw) criados e o "
              "tx_adapter/rx_gateway do up_secure.sh PARADOS. A origem dos frames é separada por contagem.")

    rows, timelines = [], {}
    total = len(scenarios) * len(modes)
    print(f"[evaluate] {total} execuções × {args.duration:g} s (interface {args.interface}, seed {args.seed})")
    run_id = 0
    for scenario in scenarios:
        for mode in modes:
            run_id += 1
            rng = random.Random(f"{args.seed}-{scenario}")
            print(f"[evaluate] ({run_id}/{total}) {scenario:<12} {mode:<12}", end="", flush=True)
            row, tl = run_once(scenario, mode, args, db, protected, key, run_id, rng)
            rows.append(row)
            timelines[(scenario, mode)] = tl
            print(f" atk aceitos {fmt(row['attacker_accepted_pct'], '%'):>9}  "
                  f"legít. rejeit. {fmt(row['legit_rejected_pct'], '%'):>8}  "
                  f"HB=1 {row['hand_brake_on_pct']}%", flush=True)

    costs = measure_costs(key, protected)
    meta = {
        "interface": args.interface, "duration_s": args.duration, "seed": args.seed,
        "tolerance_ms": args.tolerance_ms, "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}", "python_can": can.__version__,
        "protected_ids": [f"0x{i:03X}" for i in sorted(protected)],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    print_tables(rows, costs)
    written = write_outputs(args.out, rows, costs, meta, timelines, not args.no_plot)
    print(f"\n[evaluate] resultados em {args.out}: {', '.join(written)}")

    problems = check_expectations(rows)
    if problems:
        print("[evaluate] ATENÇÃO, expectativa do Checkpoint 4 não atendida:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("[evaluate] OK: com SecOC, 0% dos frames do atacante aceitos e < 0,1% de legítimos rejeitados.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
