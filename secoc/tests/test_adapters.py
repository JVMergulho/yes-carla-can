"""Testes de integração do tx_adapter + rx_gateway sobre a interface ``virtual`` do python-can
(o mesmo que o Checkpoint 2 faz com cansend/candump na VM, mas sem sudo)."""

import os
import sys
import time
import uuid

import can
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from secoc._common import open_bus  # noqa: E402
from secoc.rx_gateway import PASSTHROUGH, UNKNOWN_ID, RxGateway  # noqa: E402
from secoc.secoc import SecOC, Verdict, load_dbc, protected_ids_from_dbc  # noqa: E402
from secoc.tx_adapter import TxAdapter  # noqa: E402

DBC_PATH = os.path.join(ROOT, "data", "carla.dbc")
KEY = bytes(range(16))


class Topology:
    """ecu -> [tx_adapter] -> bus <- atacante ; bus -> [rx_gateway] -> car"""

    def __init__(self, passthrough=False):
        tag = uuid.uuid4().hex[:8]  # canais virtuais exclusivos por teste
        self.names = {n: f"{n}-{tag}" for n in ("ecu", "bus", "car")}
        self.db = load_dbc(DBC_PATH)
        protected = protected_ids_from_dbc(self.db)
        self.buses = []
        o = lambda n, ts=False: self._open(self.names[n], ts)  # noqa: E731
        self.tx = TxAdapter(o("ecu"), o("bus"), SecOC(KEY, protected), passthrough=passthrough)
        self.rx = RxGateway(o("bus", True), o("car", True), SecOC(KEY, protected), self.db,
                            passthrough=passthrough)
        self.ecu = o("ecu")        # vehicle_controls
        self.car = o("car")        # CARLA client
        self.attacker = o("bus")   # atacante (vcan1 -> cangw -> vcan0)
        self.sniffer = o("bus")    # candump vcan0
        self.tx.start()
        self.rx.start()

    def _open(self, channel, thread_safe):
        bus = open_bus("virtual", channel, thread_safe=thread_safe)
        self.buses.append(bus)
        return bus

    def close(self):
        self.tx.stop()
        self.rx.stop()
        for b in self.buses:
            b.shutdown()


@pytest.fixture
def topo():
    t = Topology()
    yield t
    t.close()


@pytest.fixture
def topo_passthrough():
    t = Topology(passthrough=True)
    yield t
    t.close()


def msg(can_id, data):
    return can.Message(arbitration_id=can_id, data=data, is_extended_id=False)


def drain(bus, timeout=0.3):
    out = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        m = bus.recv(timeout=0.05)
        if m is not None:
            out.append(m)
    return out


def test_legit_frame_reaches_car_with_original_dlc(topo):
    topo.ecu.send(msg(0x604, [0x00]))
    got = drain(topo.car)
    assert [(m.arbitration_id, bytes(m.data)) for m in got] == [(0x604, b"\x00")]


def test_shared_bus_carries_8_byte_protected_frames(topo):
    topo.ecu.send(msg(0x604, [0x00]))
    seen = drain(topo.sniffer)
    assert len(seen) == 1 and seen[0].arbitration_id == 0x604 and seen[0].dlc == 8


def test_attacker_frame_does_not_reach_car(topo):
    topo.attacker.send(msg(0x604, [0x01]))
    assert drain(topo.car) == []
    assert topo.rx.stats.by_verdict[Verdict.MALFORMED] == 1


def test_immediate_replay_is_rejected_as_replay(topo):
    topo.ecu.send(msg(0x604, [0x01]))
    captured = topo.sniffer.recv(timeout=1)
    topo.attacker.send(msg(0x604, captured.data))  # reenvio imediato (< 100 ms)
    assert len(drain(topo.car)) == 1               # só o original chega
    assert topo.rx.stats.by_verdict[Verdict.REPLAY] == 1


def test_late_replay_is_rejected_as_auth_failed(topo):
    topo.ecu.send(msg(0x604, [0x01]))
    captured = topo.sniffer.recv(timeout=1)
    assert len(drain(topo.car)) == 1
    time.sleep(0.15)                               # fora da janela de 100 ms
    topo.attacker.send(msg(0x604, captured.data))
    assert drain(topo.car) == []
    assert topo.rx.stats.by_verdict[Verdict.AUTH_FAILED] == 1


def test_unknown_id_is_dropped(topo):
    topo.attacker.send(msg(0x000, [0] * 6))  # o DoS do cyberattacks_module
    assert drain(topo.car) == []
    assert topo.rx.stats.by_id[0x000][UNKNOWN_ID] == 1


def test_unprotected_dbc_id_and_non_actuation_pass(topo):
    topo.ecu.send(msg(0x60E, list(range(8))))  # GNSS
    got = drain(topo.car)
    assert [(m.arbitration_id, bytes(m.data)) for m in got] == [(0x60E, bytes(range(8)))]


def test_sensor_telemetry_goes_back_to_bus(topo):
    topo.car.send(msg(0x611, [1, 2, 3, 4, 5, 6]))  # IMU_ACCEL
    seen = drain(topo.sniffer)
    assert [(m.arbitration_id, bytes(m.data)) for m in seen] == [(0x611, bytes([1, 2, 3, 4, 5, 6]))]
    assert drain(topo.car) == []  # não volta para o carro: sem loop


def test_no_loop_when_idle(topo):
    topo.ecu.send(msg(0x604, [0x00]))
    topo.car.send(msg(0x611, [0] * 6))
    first = drain(topo.sniffer, 0.3)
    later = drain(topo.sniffer, 0.5)
    assert len(first) == 2
    assert later == []  # barramento parado continua parado


def test_passthrough_lets_attacker_through(topo_passthrough):
    topo_passthrough.attacker.send(msg(0x604, [0x01]))
    got = drain(topo_passthrough.car)
    assert [(m.arbitration_id, bytes(m.data)) for m in got] == [(0x604, b"\x01")]
    assert topo_passthrough.rx.stats.by_verdict[PASSTHROUGH] == 1


def test_passthrough_keeps_legit_frames_unchanged(topo_passthrough):
    topo_passthrough.ecu.send(msg(0x604, [0x00]))
    seen = drain(topo_passthrough.sniffer)
    assert len(seen) == 1 and seen[0].dlc == 1
