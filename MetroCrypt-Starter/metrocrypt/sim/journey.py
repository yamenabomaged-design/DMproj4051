import os
from dataclasses import replace
from collections.abc import Sequence

from ..crypto.chain import Header, Passport, header_hash
from ..crypto.keys import EndpointKeys, Keys, PublicEndpoint
from ..crypto.message import associated_data, derive_key, seal
from ..crypto.signing import sign
from ..metro.graph import END, station_code
from ..metro.routing import Adjacency, path_time
from .station import forward


def create_passport(a: int, b: int, t_0: int, message: str, ali: EndpointKeys,
                    mohsen: PublicEndpoint) -> Passport:
    station_code(a), station_code(b)
    if type(t_0) is not int or not 0 <= t_0 < 1 << 64:
        raise ValueError("invalid creation time")
    msg_id = os.urandom(16)
    key = derive_key(ali.exchange, mohsen.exchange, msg_id)
    nonce, c, tag = seal(key, message, associated_data(msg_id, a, b))
    header = Header(msg_id, a, b, t_0, nonce, c, tag, b"")
    return Passport(replace(header, sig_0=sign(ali.signing, header_hash(header))))


def run_journey(g: Adjacency, keys: Keys, path: Sequence[int], message: str,
                *, start_time: int = 1000, timestamps: Sequence[int] | None = None,
                tolerance: int = 1) -> Passport:
    path_time(g, path)  # مسیر باید پیوسته باشد
    if timestamps is None:
        timestamps = [start_time]
        for u, v in zip(path, path[1:]):
            timestamps.append(timestamps[-1] + g[u][v])
    if len(timestamps) != len(path) or any(type(t) is not int or not 0 <= t < 1 << 64 for t in timestamps):
        raise ValueError("one unsigned 64-bit time per station is required")
    packet = create_passport(path[0], path[-1], max(0, timestamps[0] - 2), message,
                             keys.ali, keys.public.mohsen)
    for i, (me, t) in enumerate(zip(path, timestamps)):
        next_code = path[i + 1] if i + 1 < len(path) else END
        packet = forward(packet, me, keys.stations[me], next_code, t, g, keys.public, tolerance)
    return packet
