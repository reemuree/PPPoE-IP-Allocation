"""Minimal read-only SNMP v2c client (GET + GETBULK walk), stdlib only.

Built for polling OLTs gently: bulk walks with several columns per request,
short timeouts, at most one retry. No SET support at all — this client
physically cannot change anything on the device.
"""
from __future__ import annotations

import random
import socket
import threading

# BER tags
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB = 0x82
PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_GETBULK = 0xA5

EXCEPTION_TAGS = {TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB}


class SnmpError(Exception):
    pass


class SnmpTimeout(SnmpError):
    pass


# Batch size that actually worked, per (host, port, table columns). A weak
# OLT agent that choked on 25 rows must not be retried at 25 on every poll:
# that would waste a full timeout per big table every few minutes and load
# the OLT for nothing. Learned once, reused until the process restarts.
_learned_reps: dict[tuple, int] = {}
_learned_reps_lock = threading.Lock()


# --------------------------------------------------------------------------- BER encode
def _len_bytes(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len_bytes(len(content)) + content


def _enc_int(value: int) -> bytes:
    n = 1
    while not (-(1 << (8 * n - 1)) <= value < (1 << (8 * n - 1))):
        n += 1
    return _tlv(TAG_INTEGER, value.to_bytes(n, "big", signed=True))


def _enc_oid(oid: tuple[int, ...]) -> bytes:
    if len(oid) < 2:
        raise SnmpError(f"bad OID {oid}")
    out = bytes([oid[0] * 40 + oid[1]])
    for part in oid[2:]:
        if part < 0:
            raise SnmpError(f"bad OID {oid}")
        stack = [part & 0x7F]
        part >>= 7
        while part:
            stack.append(0x80 | (part & 0x7F))
            part >>= 7
        out += bytes(reversed(stack))
    return _tlv(TAG_OID, out)


def parse_oid(text: str) -> tuple[int, ...]:
    parts = [int(p) for p in text.strip().strip(".").split(".") if p != ""]
    if len(parts) < 2:
        raise SnmpError(f"bad OID {text!r}")
    return tuple(parts)


def oid_str(oid: tuple[int, ...]) -> str:
    return ".".join(str(p) for p in oid)


# --------------------------------------------------------------------------- BER decode
class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_tlv(self) -> tuple[int, bytes]:
        if self.pos >= len(self.data):
            raise SnmpError("truncated packet")
        tag = self.data[self.pos]
        self.pos += 1
        if self.pos >= len(self.data):
            raise SnmpError("truncated packet")
        first = self.data[self.pos]
        self.pos += 1
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or count > 4 or self.pos + count > len(self.data):
                raise SnmpError("bad length")
            length = int.from_bytes(self.data[self.pos:self.pos + count], "big")
            self.pos += count
        else:
            length = first
        end = self.pos + length
        if end > len(self.data):
            raise SnmpError("truncated packet")
        content = self.data[self.pos:end]
        self.pos = end
        return tag, content


def _dec_oid(content: bytes) -> tuple[int, ...]:
    if not content:
        raise SnmpError("empty OID")
    first = content[0]
    parts = [first // 40, first % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return tuple(parts)


def _dec_value(tag: int, content: bytes):
    if tag in EXCEPTION_TAGS:
        return None
    if tag == TAG_INTEGER:
        return int.from_bytes(content, "big", signed=True) if content else 0
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return int.from_bytes(content, "big") if content else 0
    if tag == TAG_OID:
        return _dec_oid(content)
    if tag == TAG_IPADDRESS and len(content) == 4:
        return ".".join(str(b) for b in content)
    if tag == TAG_NULL:
        return None
    # Octet string / opaque: keep raw bytes; callers decode text or MAC.
    return content


def decode_message(data: bytes) -> tuple[str, int, int, list[tuple[tuple[int, ...], object]]]:
    """Return (community, pdu_tag, request_id, [(oid, value), ...])."""
    top = _Reader(data)
    tag, body = top.read_tlv()
    if tag != TAG_SEQUENCE:
        raise SnmpError("not an SNMP message")
    r = _Reader(body)
    tag, version_raw = r.read_tlv()
    if tag != TAG_INTEGER:
        raise SnmpError("bad version field")
    version = int.from_bytes(version_raw, "big", signed=True)
    if version != 1:  # v2c
        raise SnmpError(f"unsupported SNMP version {version}")
    tag, community_raw = r.read_tlv()
    community = community_raw.decode("utf-8", "replace")
    pdu_tag, pdu_body = r.read_tlv()
    p = _Reader(pdu_body)
    _, rid_raw = p.read_tlv()
    request_id = int.from_bytes(rid_raw, "big", signed=True)
    _, err_raw = p.read_tlv()
    error_status = int.from_bytes(err_raw, "big", signed=True)
    _, idx_raw = p.read_tlv()
    error_index = int.from_bytes(idx_raw, "big", signed=True)
    tag, vb_list = p.read_tlv()
    if tag != TAG_SEQUENCE:
        raise SnmpError("bad varbind list")
    varbinds = []
    v = _Reader(vb_list)
    while v.pos < len(vb_list):
        tag, vb = v.read_tlv()
        if tag != TAG_SEQUENCE:
            raise SnmpError("bad varbind")
        inner = _Reader(vb)
        tag, oid_raw = inner.read_tlv()
        if tag != TAG_OID:
            raise SnmpError("bad varbind OID")
        vtag, vraw = inner.read_tlv()
        varbinds.append((_dec_oid(oid_raw), _dec_value(vtag, vraw), vtag))
    if error_status:
        raise SnmpError(f"SNMP error-status {error_status} at varbind {error_index}")
    return community, pdu_tag, request_id, varbinds


def encode_request(community: str, pdu_tag: int, request_id: int,
                   oids: list[tuple[int, ...]], non_repeaters: int = 0,
                   max_repetitions: int = 0) -> bytes:
    varbinds = b"".join(
        _tlv(TAG_SEQUENCE, _enc_oid(oid) + _tlv(TAG_NULL, b"")) for oid in oids
    )
    if pdu_tag == PDU_GETBULK:
        header = _enc_int(request_id) + _enc_int(non_repeaters) + _enc_int(max_repetitions)
    else:
        header = _enc_int(request_id) + _enc_int(0) + _enc_int(0)
    pdu = _tlv(pdu_tag, header + _tlv(TAG_SEQUENCE, varbinds))
    return _tlv(TAG_SEQUENCE, _enc_int(1) + _tlv(TAG_OCTET_STRING, community.encode()) + pdu)


# --------------------------------------------------------------------------- client
class SnmpClient:
    """One UDP socket, sequential requests. Read-only (GET/GETBULK only)."""

    def __init__(self, host: str, community: str = "public", port: int = 161,
                 timeout: float = 3.0, retries: int = 1):
        self.host = host
        self.community = community
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self._rid = random.randint(1, 1_000_000)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _request(self, pdu_tag: int, oids: list[tuple[int, ...]],
                 non_repeaters: int = 0, max_repetitions: int = 0,
                 timeout: float | None = None, retries: int | None = None):
        self._rid = (self._rid + 1) % 2_000_000_000
        rid = self._rid
        packet = encode_request(self.community, pdu_tag, rid, oids,
                                non_repeaters, max_repetitions)
        last_exc: Exception | None = None
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            return self._request_inner(packet, rid, retries)
        finally:
            if timeout is not None:
                self.sock.settimeout(self.timeout)

    def _request_inner(self, packet: bytes, rid: int, retries: int | None = None):
        last_exc: Exception | None = None
        for _ in range((self.retries if retries is None else retries) + 1):
            try:
                self.sock.sendto(packet, (self.host, self.port))
                while True:
                    data, _addr = self.sock.recvfrom(65535)
                    _comm, tag, resp_rid, varbinds = decode_message(data)
                    if tag == PDU_RESPONSE and resp_rid == rid:
                        return varbinds
                    # stray/late packet: keep waiting within this attempt
            except socket.timeout as exc:
                last_exc = exc
            except OSError as exc:
                raise SnmpError(f"cannot reach {self.host}:{self.port}: {exc}") from None
        raise SnmpTimeout(
            f"no SNMP reply from {self.host}:{self.port} "
            "(wrong community, SNMP off, or IP unreachable)") from last_exc

    def get(self, oids: list[str]) -> dict[str, object]:
        """GET several scalar OIDs in one packet. Missing ones map to None."""
        parsed = [parse_oid(o) for o in oids]
        varbinds = self._request(PDU_GET, parsed)
        out: dict[str, object] = {}
        for (oid, value, _tag), asked in zip(varbinds, parsed):
            out[oid_str(asked)] = value
        return out

    def walk_columns(self, base_oids: list[str], max_repetitions: int = 25,
                     max_rows: int = 5000,
                     timeout: float = 10.0) -> list[dict[str, object]]:
        """Bulk-walk several table columns together, row by row.

        One GETBULK request carries every column, so a 512-ONU table costs
        ~21 packets instead of one request per ONU. Returns rows keyed by
        the base OID strings; each row also has '_index' (tuple suffix).
        Stops when every column leaves its subtree / hits endOfMibView.
        """
        bases = [parse_oid(o) for o in base_oids]
        current = list(bases)
        done = [False] * len(bases)
        rows: list[dict[str, object]] = []
        cache_key = (getattr(self, "host", None), getattr(self, "port", 161),
                     tuple(base_oids))
        with _learned_reps_lock:
            learned = _learned_reps.get(cache_key)
        reps = min(max_repetitions, learned) if learned else max_repetitions
        while not all(done) and len(rows) < max_rows:
            try:
                varbinds = self._request(PDU_GETBULK, current,
                                         non_repeaters=0,
                                         max_repetitions=reps,
                                         timeout=timeout, retries=0)
            except SnmpTimeout:
                # Weak OLT agents choke on big bulk replies for large ONU
                # tables (hundreds of rows x many columns). Shrink the
                # batch and continue from where we are instead of failing.
                if reps <= 1:
                    raise
                reps = max(1, reps // 3)
                continue
            if reps < max_repetitions:
                # This smaller batch answered: remember it so the next poll
                # starts here instead of timing out at the big size again.
                with _learned_reps_lock:
                    _learned_reps[cache_key] = reps
            ncols = len(bases)
            if len(varbinds) < ncols:
                break
            progressed = False
            for rep in range(reps):
                chunk = varbinds[rep * ncols:(rep + 1) * ncols]
                if len(chunk) < ncols:
                    break
                row: dict[str, object] = {}
                row_index = None
                any_value = False
                for col, (oid, value, tag) in enumerate(chunk):
                    base = bases[col]
                    if done[col] or tag in EXCEPTION_TAGS or oid[:len(base)] != base \
                            or len(oid) <= len(base):
                        done[col] = True
                        row[base_oids[col]] = None
                        continue
                    row[base_oids[col]] = value
                    current[col] = oid
                    progressed = True
                    any_value = True
                    if row_index is None:
                        row_index = oid[len(base):]
                if not any_value:
                    break
                row["_index"] = row_index
                rows.append(row)
                if len(rows) >= max_rows:
                    break
            if not progressed:
                break
        return rows
