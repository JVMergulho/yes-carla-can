"""SecOC-lite: autenticação de frames CAN no estilo AUTOSAR SecOC (Profile 1).

Formato do frame protegido (sempre 8 bytes, Classical CAN):

    bytes 0-3 : payload original do DBC, completado com zeros até 4 bytes
    byte  4   : 8 bits menos significativos do freshness value (FV)
    bytes 5-7 : 24 bits mais significativos do AES-128-CMAC

    MAC = CMAC_K( CAN-ID (4 B, big-endian) || payload (4 B) || FV completo (8 B, big-endian) )

O FV é baseado em tempo (milissegundos desde a época), estritamente crescente por
ID no emissor. Todos os nós compartilham o relógio do host, o equivalente ao tempo
global sincronizado do AUTOSAR (StbM). O receptor reconstrói o FV completo como o
valor mais próximo do timestamp de recepção cujos 8 bits menos significativos
coincidem com o byte 4.

Este módulo não importa ``can_network`` (que importa ``carla``): roda sem CARLA.
"""

import hmac
import os
import stat
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Optional, Set

from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms

PROTECTED_FRAME_LEN = 8
PAYLOAD_LEN = 4
FV_LSB_BITS = 8
FV_MODULUS = 1 << FV_LSB_BITS          # 256
MAC_LEN = 3                             # 24 bits
KEY_LEN = 16                            # AES-128
DEFAULT_TOLERANCE_MS = 100

# Mensagens de atuação protegidas por padrão (todas com DLC <= 4 no data/carla.dbc).
DEFAULT_PROTECTED_NAMES = (
    "THROTTLE",
    "BRAKE",
    "STEER",
    "REVERSE",
    "HAND_BRAKE",
    "AUTOPILOT",
    "MANUAL_TRANSMISSION",
    "GEAR",
    "DOORS",
    "GENERAL_LIGHTS",
)

# Atributo de mensagem opcional do DBC (BA_DEF_ BO_ "GenMsgSecOC" INT 0 1;).
SECOC_DBC_ATTRIBUTE = "GenMsgSecOC"


class Verdict:
    ACCEPTED = "accepted"
    NOT_PROTECTED = "not_protected"
    MALFORMED = "malformed"
    AUTH_FAILED = "auth_failed"
    REPLAY = "replay"

    REJECTIONS = (MALFORMED, AUTH_FAILED, REPLAY)
    ALL = (ACCEPTED, NOT_PROTECTED, MALFORMED, AUTH_FAILED, REPLAY)


@dataclass(frozen=True)
class VerificationResult:
    verdict: str
    payload: Optional[bytes] = None     # payload original (4 bytes) se aceito / intacto se não protegido
    freshness: Optional[int] = None     # FV completo reconstruído (quando houve reconstrução)

    @property
    def accepted(self) -> bool:
        return self.verdict in (Verdict.ACCEPTED, Verdict.NOT_PROTECTED)


# ---------------------------------------------------------------------------
# Chaves
# ---------------------------------------------------------------------------

def generate_key(path, force: bool = False) -> bytes:
    """Gera uma chave AES-128 aleatória e grava em ``path`` (hex, permissão 600)."""
    path = os.fspath(path)
    if os.path.exists(path) and not force:
        raise FileExistsError(f"{path} já existe (use force=True para sobrescrever)")
    key = os.urandom(KEY_LEN)
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, (key.hex() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return key


def load_key(path) -> bytes:
    """Lê uma chave em hex (16 bytes) gravada por ``generate_key``."""
    with open(os.fspath(path), "r", encoding="ascii") as fh:
        text = fh.read().strip()
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise ValueError(f"{path}: chave não está em hexadecimal") from None
    if len(key) != KEY_LEN:
        raise ValueError(f"{path}: chave deve ter {KEY_LEN} bytes, tem {len(key)}")
    return key


# ---------------------------------------------------------------------------
# DBC
# ---------------------------------------------------------------------------

def load_dbc(path):
    """Carrega o DBC direto com cantools (sem passar por ``can_network``)."""
    import cantools

    return cantools.database.load_file(os.fspath(path))


def _dbc_secoc_flags(db) -> Optional[Dict[str, bool]]:
    """Devolve {nome: protegido} se o DBC define ``GenMsgSecOC``; senão None."""
    dbc_specifics = getattr(db, "dbc", None)
    if dbc_specifics is None:
        return None
    definitions = dbc_specifics.attribute_definitions
    if SECOC_DBC_ATTRIBUTE not in definitions:
        return None
    default = definitions[SECOC_DBC_ATTRIBUTE].default_value
    default = int(default) if default not in (None, "") else 0
    flags = {}
    for msg in db.messages:
        value = default
        if msg.dbc is not None and SECOC_DBC_ATTRIBUTE in msg.dbc.attributes:
            value = int(msg.dbc.attributes[SECOC_DBC_ATTRIBUTE].value)
        flags[msg.name] = bool(value)
    return flags


def protected_ids_from_dbc(db, names: Optional[Iterable[str]] = None) -> Set[int]:
    """IDs a proteger.

    - Se o DBC define o atributo ``GenMsgSecOC``, ele é a fonte de verdade.
    - Senão, protege ``names`` (padrão: as mensagens de atuação do plugin) que
      existirem no DBC.
    - Lança ``ValueError`` se alguma mensagem protegida tiver mais de 4 bytes.
    """
    flags = _dbc_secoc_flags(db)
    if flags is not None:
        selected = [m for m in db.messages if flags.get(m.name)]
    else:
        wanted = set(DEFAULT_PROTECTED_NAMES if names is None else names)
        selected = [m for m in db.messages if m.name in wanted]

    too_long = [f"{m.name} ({m.length} B)" for m in selected if m.length > PAYLOAD_LEN]
    if too_long:
        raise ValueError(
            "SecOC-lite só protege mensagens com até 4 bytes em Classical CAN: "
            + ", ".join(too_long)
        )
    return {m.frame_id for m in selected}


# ---------------------------------------------------------------------------
# SecOC
# ---------------------------------------------------------------------------

class SecOC:
    """Proteção e verificação de frames. Thread-safe."""

    def __init__(
        self,
        key: bytes,
        protected_ids: Iterable[int],
        tolerance_ms: int = DEFAULT_TOLERANCE_MS,
        clock: Callable[[], float] = time.time,
    ):
        if len(key) != KEY_LEN:
            raise ValueError(f"a chave deve ter {KEY_LEN} bytes")
        tolerance_ms = int(tolerance_ms)
        if not 0 <= tolerance_ms < FV_MODULUS // 2:
            raise ValueError(
                f"tolerance_ms deve estar em [0, {FV_MODULUS // 2}): acima disso a "
                "reconstrução do FV a partir de 8 bits fica ambígua"
            )
        self._key = bytes(key)
        self.protected_ids = frozenset(int(i) for i in protected_ids)
        self.tolerance_ms = tolerance_ms
        self.clock = clock
        self._lock = threading.Lock()
        self._last_sent_fv: Dict[int, int] = {}
        self._last_accepted_fv: Dict[int, int] = {}
        self.counters: Counter = Counter()                  # veredito -> n
        self.counters_by_id: Dict[int, Counter] = defaultdict(Counter)  # id -> veredito -> n

    # -- helpers ---------------------------------------------------------

    def is_protected(self, can_id: int) -> bool:
        return can_id in self.protected_ids

    def _now_ms(self) -> int:
        return int(self.clock() * 1000)

    def _mac(self, can_id: int, payload4: bytes, fv: int) -> bytes:
        c = CMAC(algorithms.AES(self._key))
        c.update(can_id.to_bytes(4, "big") + payload4 + fv.to_bytes(8, "big"))
        return c.finalize()[:MAC_LEN]

    def _count(self, can_id: int, verdict: str) -> None:
        self.counters[verdict] += 1
        self.counters_by_id[can_id][verdict] += 1

    @staticmethod
    def reconstruct_fv(lsb: int, reference_ms: int) -> int:
        """FV completo mais próximo de ``reference_ms`` cujo byte baixo é ``lsb``."""
        offset = (lsb - reference_ms + FV_MODULUS // 2) % FV_MODULUS - FV_MODULUS // 2
        return reference_ms + offset

    # -- emissor ---------------------------------------------------------

    def protect(self, can_id: int, data) -> bytes:
        """Devolve o frame protegido (8 bytes) para um ID protegido."""
        data = bytes(data)
        if not self.is_protected(can_id):
            raise ValueError(f"0x{can_id:X} não é um ID protegido")
        if len(data) > PAYLOAD_LEN:
            raise ValueError(f"payload de 0x{can_id:X} tem {len(data)} bytes (máx. {PAYLOAD_LEN})")
        payload4 = data.ljust(PAYLOAD_LEN, b"\x00")
        with self._lock:
            fv = max(self._now_ms(), self._last_sent_fv.get(can_id, -1) + 1)
            self._last_sent_fv[can_id] = fv
        return payload4 + bytes([fv % FV_MODULUS]) + self._mac(can_id, payload4, fv)

    # -- receptor --------------------------------------------------------

    def verify(self, can_id: int, data, timestamp: Optional[float] = None) -> VerificationResult:
        """Verifica um frame recebido.

        ``timestamp`` é o instante de recepção em segundos desde a época
        (``can.Message.timestamp``); se for 0/None usa o relógio local.
        """
        data = bytes(data)
        if not self.is_protected(can_id):
            with self._lock:
                self._count(can_id, Verdict.NOT_PROTECTED)
            return VerificationResult(Verdict.NOT_PROTECTED, data)

        # 1. tamanho
        if len(data) != PROTECTED_FRAME_LEN:
            with self._lock:
                self._count(can_id, Verdict.MALFORMED)
            return VerificationResult(Verdict.MALFORMED)

        ref_ms = int(timestamp * 1000) if timestamp else self._now_ms()
        payload4 = data[:PAYLOAD_LEN]
        fv = self.reconstruct_fv(data[PAYLOAD_LEN], ref_ms)

        # 2. MAC + janela de tempo (sem diferenciar os dois casos)
        expected = self._mac(can_id, payload4, fv)
        mac_ok = hmac.compare_digest(expected, data[PAYLOAD_LEN + 1:])
        in_window = abs(fv - ref_ms) <= self.tolerance_ms

        with self._lock:
            if not (mac_ok and in_window):
                self._count(can_id, Verdict.AUTH_FAILED)
                return VerificationResult(Verdict.AUTH_FAILED, freshness=fv)
            # 3. freshness estritamente crescente por ID
            if fv <= self._last_accepted_fv.get(can_id, -1):
                self._count(can_id, Verdict.REPLAY)
                return VerificationResult(Verdict.REPLAY, freshness=fv)
            # 4. aceito
            self._last_accepted_fv[can_id] = fv
            self._count(can_id, Verdict.ACCEPTED)
        return VerificationResult(Verdict.ACCEPTED, payload4, fv)
