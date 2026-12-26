"""Local corrupted-packet fixtures for exercising defensive checks."""

from dataclasses import replace

from ..crypto.chain import Passport


def _flip(data: bytes) -> bytes:
    if not data:
        raise ValueError("there is no bit to change")
    return bytes([data[0] ^ 1]) + data[1:]


def changed_timestamp(packet: Passport, index: int) -> Passport:
    records = list(packet.records)
    records[index] = replace(records[index], t_i=records[index].t_i + 1)
    return replace(packet, records=tuple(records))


def changed_next(packet: Passport, index: int, next_code: int) -> Passport:
    records = list(packet.records)
    records[index] = replace(records[index], next=next_code)
    return replace(packet, records=tuple(records))


def remove_stamp(packet: Passport, index: int) -> Passport:
    records = list(packet.records)
    del records[index]
    return replace(packet, records=tuple(records))


def swap_stamps(packet: Passport, first: int, second: int) -> Passport:
    records = list(packet.records)
    records[first], records[second] = records[second], records[first]
    return replace(packet, records=tuple(records))


def invalid_stamp_signature(packet: Passport, index: int) -> Passport:
    records = list(packet.records)
    records[index] = replace(records[index], sig_i=_flip(records[index].sig_i))
    return replace(packet, records=tuple(records))


def damaged_ciphertext(packet: Passport) -> Passport:
    return replace(packet, header=replace(packet.header, C=_flip(packet.header.C)))


def damaged_tag(packet: Passport) -> Passport:
    return replace(packet, header=replace(packet.header, tag=_flip(packet.header.tag)))
