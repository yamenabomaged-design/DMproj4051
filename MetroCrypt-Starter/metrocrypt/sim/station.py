from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import Passport, Record, header_hash, record_hash
from ..crypto.keys import PublicDirectory
from ..crypto.signing import sign
from ..metro.graph import END, NO_STATION
from ..metro.routing import Adjacency
from .verifier import inspect_stamps


def stamp(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int) -> Passport:
    header = packet.header
    last = packet.records[-1] if packet.records else None
    if me != (last.next if last else header.a) or me == END:
        raise ValueError("passport is not expected at this station")
    if next_code == END and me != header.b:
        raise ValueError("END is only allowed at the destination")
    if len(packet.records) >= 0xFFFF:
        raise ValueError("too many stamps")
    if type(t) is not int or not 0 <= t < 1 << 64:
        raise ValueError("invalid timestamp")
    unsigned = Record(len(packet.records) + 1, last.station if last else NO_STATION, me, next_code, t,
                      record_hash(last) if last else header_hash(header), b"")
    signed = replace(unsigned, sig_i=sign(private_key, record_hash(unsigned)))
    return Passport(header, packet.records + (signed,))


def forward(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int,
            g: Adjacency, directory: PublicDirectory, tolerance: int = 1) -> Passport:
    findings, _ = inspect_stamps(packet, directory.ali.signing, directory.stations, g,
                                 tolerance, complete=False)
    if findings:
        raise ValueError("invalid incoming passport: " + ", ".join(map(str, findings)))
    if me not in g or (next_code != END and next_code not in g[me]):
        raise ValueError("next station is not adjacent")
    if packet.records:
        last = packet.records[-1]
        if me not in g[last.station] or t - last.t_i < g[last.station][me] - tolerance:
            raise ValueError("incoming hop or time is invalid")
    elif t < packet.header.t_0:
        raise ValueError("stamp predates the passport")
    return stamp(packet, me, private_key, next_code, t)
