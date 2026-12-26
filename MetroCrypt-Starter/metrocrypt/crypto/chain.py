import hashlib
import json
import struct
from dataclasses import dataclass


HASH_BYTES = 32
SIGNATURE_BYTES = 64
HEADER_BYTES = 124
STAMP_BYTES = 112
JSON_FORMAT = "metrocrypt-passport-v1"


@dataclass(frozen=True)
class Header:
    msg_id: bytes
    a: int
    b: int
    t_0: int
    nonce: bytes
    C: bytes
    tag: bytes
    sig_0: bytes


@dataclass(frozen=True)
class Record:
    i: int
    prev: int
    station: int
    next: int
    t_i: int
    h_prev: bytes
    sig_i: bytes


@dataclass(frozen=True)
class Passport:
    header: Header
    records: tuple[Record, ...] = ()


def _uint(value: int, bits: int) -> None:
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"value does not fit in {bits} bits: {value!r}")


def _bytes(value: bytes, size: int | None = None) -> None:
    if not isinstance(value, bytes) or (size is not None and len(value) != size):
        raise ValueError("invalid byte field")


def _body(r: Record) -> bytes:
    return struct.pack(">HHHHQ32s", r.i, r.prev, r.station, r.next, r.t_i, r.h_prev)


def header_hash(header: Header) -> bytes:
    return hashlib.sha256(header.msg_id + struct.pack(">HHQ", header.a, header.b, header.t_0)
                          + hashlib.sha256(header.C).digest()).digest()


def record_hash(record: Record) -> bytes:
    return hashlib.sha256(record.h_prev + _body(record)).digest()


def serialize(packet: Passport) -> bytes:
    h = packet.header
    _bytes(h.msg_id, 16), _bytes(h.nonce, 12), _bytes(h.tag, 16), _bytes(h.sig_0, SIGNATURE_BYTES)
    _bytes(h.C), _uint(h.a, 16), _uint(h.b, 16), _uint(h.t_0, 64), _uint(len(h.C), 32)
    parts = [struct.pack(">16sHHQ12sI", h.msg_id, h.a, h.b, h.t_0, h.nonce, len(h.C)),
             h.C, h.tag, h.sig_0]
    for r in packet.records:
        for value in (r.i, r.prev, r.station, r.next):
            _uint(value, 16)
        _uint(r.t_i, 64), _bytes(r.h_prev, HASH_BYTES), _bytes(r.sig_i, SIGNATURE_BYTES)
        parts += [_body(r), r.sig_i]
    return b"".join(parts)


def deserialize(data: bytes) -> Passport:
    if len(data) < HEADER_BYTES:
        raise ValueError("packet is too short")
    msg_id, a, b, t_0, nonce, size = struct.unpack_from(">16sHHQ12sI", data)
    start = HEADER_BYTES + size
    if len(data) < start or (len(data) - start) % STAMP_BYTES:
        raise ValueError("packet length does not match its contents")
    c = bytes(data[44:44 + size])
    tag = bytes(data[44 + size:60 + size])
    header = Header(msg_id, a, b, t_0, nonce, c, tag, bytes(data[60 + size:start]))
    records = []
    for offset in range(start, len(data), STAMP_BYTES):
        fields = struct.unpack_from(">HHHHQ32s", data, offset)
        records.append(Record(*fields, bytes(data[offset + 48:offset + STAMP_BYTES])))
    return Passport(header, tuple(records))


def serialize_json(packet: Passport) -> str:
    return json.dumps({"format": JSON_FORMAT, "packet_hex": serialize(packet).hex()})


def deserialize_json(data: str) -> Passport:
    value = json.loads(data)
    if (not isinstance(value, dict) or value.get("format") != JSON_FORMAT
            or not isinstance(value.get("packet_hex"), str)):
        raise ValueError("invalid passport JSON")
    return deserialize(bytes.fromhex(value["packet_hex"]))
