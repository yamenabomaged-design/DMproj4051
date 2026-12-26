import threading
from collections.abc import Mapping, MutableSet, Set
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ..crypto.chain import Passport, deserialize, header_hash, record_hash
from ..crypto.keys import PublicDirectory
from ..crypto.message import (MessageError, MessageTextError, associated_data, derive_key,
                              open_message)
from ..crypto.signing import check
from ..metro.compare import Comparison, compare
from ..metro.graph import END, NO_STATION
from ..metro.routing import Adjacency


VALID_SHORTEST = "VALID-SHORTEST"
VALID_ALTERNATIVE = "VALID-ALTERNATIVE"
REJECTED = "REJECTED"
_REPLAY_LOCK = threading.Lock()


@dataclass(frozen=True)
class Finding:
    code: str
    position: int | None = None

    def __str__(self) -> str:
        return self.code if self.position is None else f"{self.code}({self.position})"


@dataclass(frozen=True)
class Report:
    status: str
    path: tuple[int, ...] = ()
    errors: tuple[Finding, ...] = ()
    comparison: Comparison | None = None
    message: str | None = None

    @property
    def first_bad_record(self) -> int | None:
        return min((f.position for f in self.errors if f.position is not None), default=None)


def inspect_stamps(packet: Passport, sender_key: Ed25519PublicKey,
                   station_keys: Mapping[int, Ed25519PublicKey], g: Adjacency,
                   tolerance: int, *, complete: bool) -> tuple[list[Finding], list[int]]:
    header, records = packet.header, packet.records
    findings, path = [], [r.station for r in records]
    previous_hash = header_hash(header)
    if not check(sender_key, header.sig_0, previous_hash):
        findings.append(Finding("bad_sender_sig"))
    previous = None
    # جایگاه i همان جایگاه در فهرست دریافتی است؛ پس از خطا هم ادامه می‌دهیم
    for i, r in enumerate(records, 1):
        digest = record_hash(r)
        if not check(station_keys.get(r.station), r.sig_i, digest):
            findings.append(Finding("bad_sig", i))
        if r.h_prev != previous_hash:
            findings.append(Finding("broken_link", i))
        expected_station = previous.next if previous else header.a
        expected_prev = previous.station if previous else NO_STATION
        if (r.i != i or r.prev != expected_prev or r.station != expected_station
                or (r.next == END and i < len(records))):
            findings.append(Finding("wrong_order", i))
        if previous:
            weight = g[previous.station].get(r.station) if previous.station in g else None
            if weight is None:
                findings.append(Finding("no_edge", i))
            elif r.t_i - previous.t_i < weight - tolerance:
                findings.append(Finding("bad_time", i))
        else:
            if r.station not in g:
                findings.append(Finding("no_edge", i))
            if r.t_i < header.t_0:
                findings.append(Finding("bad_time", i))
        previous, previous_hash = r, digest
    if complete and (not records or records[0].station != header.a
                     or records[-1].next != END or records[-1].station != header.b):
        findings.append(Finding("incomplete_path"))
    return findings, path


def verify(packet: Passport, sender_key: Ed25519PublicKey,
           station_keys: Mapping[int, Ed25519PublicKey], g: Adjacency,
           seen_ids: Set[bytes], tolerance: int = 1) -> tuple[list[Finding], list[int]]:
    findings = [Finding("replay")] if packet.header.msg_id in seen_ids else []
    more, path = inspect_stamps(packet, sender_key, station_keys, g, tolerance, complete=True)
    return findings + more, path


def receive(packet: Passport | bytes, private_key: X25519PrivateKey, directory: PublicDirectory,
            g: Adjacency, seen_ids: MutableSet[bytes], *, tolerance: int = 1, k: int = 10) -> Report:
    if isinstance(packet, (bytes, bytearray)):
        try:
            packet = deserialize(bytes(packet))
        except ValueError:
            return Report(REJECTED, errors=(Finding("malformed_packet"),))
    findings, path = verify(packet, directory.ali.signing, directory.stations, g, seen_ids, tolerance)

    def rejected(errors):
        return Report(REJECTED, tuple(path), tuple(errors))

    if findings:
        return rejected(findings)
    h = packet.header
    try:
        key = derive_key(private_key, directory.ali.exchange, h.msg_id)
        message = open_message(key, h.nonce, h.C, h.tag, associated_data(h.msg_id, h.a, h.b))
    except MessageTextError:
        return rejected([Finding("invalid_text")])
    except MessageError:
        return rejected([Finding("bad_tag")])
    comparison = compare(g, path, [r.t_i for r in packet.records], k)
    with _REPLAY_LOCK:  # بررسی و ثبت شناسه به صورت تجزیه‌ناپذیر
        if h.msg_id in seen_ids:
            return rejected([Finding("replay")])
        seen_ids.add(h.msg_id)
    status = VALID_SHORTEST if comparison.delta == 0 else VALID_ALTERNATIVE
    return Report(status, tuple(path), (), comparison, message)
