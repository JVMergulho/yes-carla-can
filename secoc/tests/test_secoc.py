"""Testes da biblioteca secoc/secoc.py. Rodar da raiz: python -m pytest tests secoc/tests"""

import os
import stat
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from secoc.secoc import (  # noqa: E402
    DEFAULT_PROTECTED_NAMES,
    SecOC,
    Verdict,
    generate_key,
    load_dbc,
    load_key,
    protected_ids_from_dbc,
)

DBC_PATH = os.path.join(ROOT, "data", "carla.dbc")
KEY = bytes(range(16))
OTHER_KEY = bytes(range(1, 17))
T0 = 1_800_000_000.0  # segundos desde a época


class FakeClock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture(scope="module")
def db():
    return load_dbc(DBC_PATH)


@pytest.fixture(scope="module")
def protected(db):
    return protected_ids_from_dbc(db)


def make(protected_ids, key=KEY, clock=None, **kw):
    return SecOC(key, protected_ids, clock=clock or FakeClock(), **kw)


def sample_payload(msg):
    """Payload válido para qualquer mensagem do DBC (sinais no mínimo + 1 quando possível)."""
    values = {s.name: (1 if (s.maximum or 0) >= 1 else 0) for s in msg.signals}
    return msg.encode(values)


# -- DBC ---------------------------------------------------------------------

def test_default_protected_ids_match_dbc(db, protected):
    names = {db.get_message_by_frame_id(i).name for i in protected}
    assert names == set(DEFAULT_PROTECTED_NAMES)
    assert protected == {0x600, 0x601, 0x602, 0x603, 0x604, 0x605, 0x606, 0x607, 0x60C, 0x60D}


def test_names_missing_from_dbc_are_ignored(db):
    assert protected_ids_from_dbc(db, ["HAND_BRAKE", "NOT_IN_DBC"]) == {0x604}


def test_protected_message_with_8_bytes_raises(db):
    with pytest.raises(ValueError):
        protected_ids_from_dbc(db, ["HAND_BRAKE", "GNSS"])


def test_genmsgsecoc_attribute_is_source_of_truth(tmp_path):
    with open(DBC_PATH) as fh:
        text = fh.read()
    text = text.replace(
        'BA_DEF_ BO_ "GenMsgCycleTime" INT 0 10000;',
        'BA_DEF_ BO_ "GenMsgCycleTime" INT 0 10000;\nBA_DEF_ BO_ "GenMsgSecOC" INT 0 1;',
    ).replace(
        'BA_DEF_DEF_ "GenMsgCycleTime" 0;',
        'BA_DEF_DEF_ "GenMsgCycleTime" 0;\nBA_DEF_DEF_ "GenMsgSecOC" 0;',
    ) + 'BA_ "GenMsgSecOC" BO_ 1540 1;\nBA_ "GenMsgSecOC" BO_ 1548 1;\n'
    path = tmp_path / "secoc.dbc"
    path.write_text(text)
    assert protected_ids_from_dbc(load_dbc(path)) == {0x604, 0x60C}


# -- ida e volta -----------------------------------------------------------------

def test_roundtrip_every_protected_message(db, protected):
    clock = FakeClock()
    tx = make(protected, clock=clock)
    rx = make(protected, clock=clock)
    for can_id in sorted(protected):
        msg = db.get_message_by_frame_id(can_id)
        data = sample_payload(msg)
        frame = tx.protect(can_id, data)
        assert len(frame) == 8
        res = rx.verify(can_id, frame, clock.t + 0.002)
        assert res.verdict == Verdict.ACCEPTED, msg.name
        assert res.payload[: msg.length] == data
        assert res.payload == data.ljust(4, b"\x00")
        assert msg.decode(res.payload[: msg.length])  # decodificável como hoje


# -- autenticação --------------------------------------------------------------

@pytest.mark.parametrize("index", [0, 3, 4])
def test_tampered_payload_or_fv_fails(protected, index):
    tx, rx = make(protected), make(protected)
    frame = bytearray(tx.protect(0x604, b"\x00"))
    frame[index] ^= 0x01
    assert rx.verify(0x604, bytes(frame), T0).verdict == Verdict.AUTH_FAILED


@pytest.mark.parametrize("index", [5, 6, 7])
def test_tampered_mac_fails(protected, index):
    tx, rx = make(protected), make(protected)
    frame = bytearray(tx.protect(0x604, b"\x00"))
    frame[index] ^= 0x80
    assert rx.verify(0x604, bytes(frame), T0).verdict == Verdict.AUTH_FAILED


def test_wrong_key_fails(protected):
    frame = make(protected, key=OTHER_KEY).protect(0x604, b"\x01")
    assert make(protected).verify(0x604, frame, T0).verdict == Verdict.AUTH_FAILED


def test_mac_bound_to_can_id(protected):
    frame = make(protected).protect(0x603, b"\x01")  # REVERSE
    assert make(protected).verify(0x604, frame, T0).verdict == Verdict.AUTH_FAILED


# -- freshness ------------------------------------------------------------------

def test_same_frame_twice_is_replay(protected):
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    assert rx.verify(0x604, frame, T0 + 0.001).verdict == Verdict.ACCEPTED
    assert rx.verify(0x604, frame, T0 + 0.010).verdict == Verdict.REPLAY


def test_older_frame_after_newer_is_replay(protected):
    clock = FakeClock()
    tx, rx = make(protected, clock=clock), make(protected, clock=clock)
    old = tx.protect(0x604, b"\x01")
    clock.t += 0.010
    new = tx.protect(0x604, b"\x00")
    assert rx.verify(0x604, new, clock.t).verdict == Verdict.ACCEPTED
    assert rx.verify(0x604, old, clock.t + 0.001).verdict == Verdict.REPLAY


def test_frame_verified_150ms_later_is_rejected(protected):
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    res = rx.verify(0x604, frame, T0 + 0.150)
    assert res.verdict == Verdict.AUTH_FAILED
    assert not res.accepted


def test_frame_within_tolerance_is_accepted(protected):
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    assert rx.verify(0x604, frame, T0 + 0.099).verdict == Verdict.ACCEPTED


def test_old_capture_replayed_much_later_fails_mac(protected):
    """Replay de uma captura antiga: o FV reconstruído é outro, o MAC não confere."""
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    for delay in (0.256, 1.0, 60.0):
        assert rx.verify(0x604, frame, T0 + delay).verdict == Verdict.AUTH_FAILED


def test_fv_strictly_increasing_with_stopped_clock(protected):
    tx = make(protected)  # relógio parado
    frames = [tx.protect(0x604, b"\x00") for _ in range(5)]
    fvs = [f[4] for f in frames]
    assert fvs == [(int(T0 * 1000) + i) % 256 for i in range(5)]
    assert len(set(frames)) == 5
    rx = make(protected)
    verdicts = [rx.verify(0x604, f, T0).verdict for f in frames]
    assert verdicts == [Verdict.ACCEPTED] * 5


def test_fv_wraparound_of_low_byte_is_accepted(protected):
    base_ms = (int(T0 * 1000) // 256 + 1) * 256 - 1  # LSB == 0xFF
    clock = FakeClock(base_ms / 1000 + 0.0001)
    tx, rx = make(protected, clock=clock), make(protected, clock=clock)
    first = tx.protect(0x604, b"\x00")
    clock.t = (base_ms + 1) / 1000 + 0.0001
    second = tx.protect(0x604, b"\x00")
    assert (first[4], second[4]) == (0xFF, 0x00)
    assert rx.verify(0x604, first, (base_ms + 1) / 1000).verdict == Verdict.ACCEPTED
    assert rx.verify(0x604, second, (base_ms + 1) / 1000).verdict == Verdict.ACCEPTED


def test_reconstruct_fv_picks_nearest():
    assert SecOC.reconstruct_fv(0x00, 1000 * 256 - 1) == 1000 * 256
    assert SecOC.reconstruct_fv(0xFF, 1000 * 256) == 1000 * 256 - 1
    assert SecOC.reconstruct_fv(0x10, 1000 * 256 + 0x10) == 1000 * 256 + 0x10


def test_zero_timestamp_uses_local_clock(protected):
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    assert rx.verify(0x604, frame, 0).verdict == Verdict.ACCEPTED


# -- formato / configuração ----------------------------------------------------

def test_attacker_one_byte_frame_is_malformed(protected):
    rx = make(protected)
    assert rx.verify(0x604, b"\x01", T0).verdict == Verdict.MALFORMED
    assert rx.verify(0x60D, b"\x04\x00", T0).verdict == Verdict.MALFORMED


def test_unprotected_id_passes_intact(protected):
    rx = make(protected)
    data = bytes([1, 2, 3, 4, 5, 6, 7, 8])
    res = rx.verify(0x60E, data, T0)
    assert res.verdict == Verdict.NOT_PROTECTED
    assert res.payload == data
    with pytest.raises(ValueError):
        make(protected).protect(0x60E, data)


@pytest.mark.parametrize("tol", [128, 200, -1])
def test_tolerance_out_of_range_raises(protected, tol):
    with pytest.raises(ValueError):
        make(protected, tolerance_ms=tol)


def test_tolerance_127_is_allowed(protected):
    assert make(protected, tolerance_ms=127).tolerance_ms == 127


def test_payload_longer_than_4_bytes_raises(protected):
    with pytest.raises(ValueError):
        make(protected).protect(0x604, bytes(5))


def test_counters_by_verdict_and_id(protected):
    tx, rx = make(protected), make(protected)
    frame = tx.protect(0x604, b"\x01")
    rx.verify(0x604, frame, T0)
    rx.verify(0x604, frame, T0)
    rx.verify(0x604, b"\x01", T0)
    rx.verify(0x60E, b"\x00\x00", T0)
    assert rx.counters[Verdict.ACCEPTED] == 1
    assert rx.counters[Verdict.REPLAY] == 1
    assert rx.counters[Verdict.MALFORMED] == 1
    assert rx.counters_by_id[0x604][Verdict.ACCEPTED] == 1
    assert rx.counters_by_id[0x60E][Verdict.NOT_PROTECTED] == 1


# -- chaves --------------------------------------------------------------------

def test_generate_and_load_key(tmp_path):
    path = tmp_path / "k" / "secoc.key"
    key = generate_key(path)
    assert len(key) == 16
    assert load_key(path) == key
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with pytest.raises(FileExistsError):
        generate_key(path)
    new_key = generate_key(path, force=True)
    assert load_key(path) == new_key


def test_load_key_rejects_bad_content(tmp_path):
    path = tmp_path / "bad.key"
    path.write_text("abcd\n")
    with pytest.raises(ValueError):
        load_key(path)
    path.write_text("zz" * 16)
    with pytest.raises(ValueError):
        load_key(path)
