from collections.abc import Iterator
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import serialize, serialize_json
from ..crypto.keys import Keys
from ..metro.graph import END, ClosureNotice, Graph, apply_closure
from ..metro.routing import dijkstra, k_shortest_paths
from . import attacks
from .journey import create_passport, run_journey
from .station import stamp
from .verifier import REJECTED, Finding, Report, receive


SCENARIOS = (
    "normal", "alternative", "equal-time", "loop", "closure", "delay",
    "changed-time", "changed-next", "missing-stamp", "missing-last", "reordered-stamps",
    "invalid-stamp", "changed-message", "changed-tag", "replay", "nonadjacent",
    "impossible-time", "invalid-closure",
)


def simulate(g: Graph, keys: Keys, src: int, dst: int, message: str, scenario: str = "normal",
             *, k: int = 10, tolerance: int = 1, close_edge: tuple[int, int] | None = None,
             passport_json: Path | None = None) -> Iterator[Report]:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}")
    seen: set[bytes] = set()
    if scenario == "invalid-closure":
        a, b = next((u, v) for u in g for v in g[u])
        try:
            apply_closure(g, ClosureNotice.issue(a, b, Ed25519PrivateKey.generate()), keys.public.control)
        except ValueError:
            yield Report(REJECTED, errors=(Finding("invalid_closure"),))
        return
    best = dijkstra(g, src, dst)
    if best is None:
        raise ValueError("destination is unreachable")
    cost, path = best

    if scenario == "closure":
        edges = [close_edge] if close_edge else zip(path, path[1:])
        for a, b in edges:
            notice = ClosureNotice.issue(a, b, keys.control)
            closed = apply_closure(g, notice, keys.public.control)
            route = dijkstra(closed, src, dst)
            if route:
                g, path = closed, route[1]
                break
        else:
            raise ValueError("this closure disconnects the endpoints")
    elif scenario in ("alternative", "equal-time"):
        same = scenario == "equal-time"
        path = next((p for c, p in k_shortest_paths(g, src, dst, k)
                     if p != best[1] and (c == cost) == same), None)
        if path is None:
            raise ValueError(f"no {scenario} route among the first {k} paths")
    elif scenario == "loop":
        if len(path) < 2:
            raise ValueError("a loop needs distinct endpoints")
        path = path[:2] + path

    times = [1000]
    for u, v in zip(path, path[1:]):
        times.append(times[-1] + g[u][v])
    if scenario == "delay":
        times[-1] += 13
    needed = {"changed-time": 2, "changed-next": 2, "invalid-stamp": 2, "impossible-time": 2,
              "reordered-stamps": 2, "missing-last": 1, "missing-stamp": 3}.get(scenario, 0)
    if len(path) < needed:
        raise ValueError(f"{scenario} needs a route with at least {needed} stations")

    if scenario in ("nonadjacent", "impossible-time"):
        # مُهرهای واقعاً امضاشده ولی ناسازگار (بدون کنترل ایستگاه)
        if scenario == "nonadjacent":
            if src == dst or dst in g[src]:
                raise ValueError("choose endpoints without a direct edge")
            path, times = [src, dst], [1000, 1000 + cost]
        else:
            short = g[path[0]][path[1]] - tolerance - 1
            if short < 0:
                raise ValueError("the first edge is too short for this tolerance")
            times[1] = times[0] + short
        packet = create_passport(src, dst, 998, message, keys.ali, keys.public.mohsen)
        for i, me in enumerate(path):
            following = path[i + 1] if i + 1 < len(path) else END
            packet = stamp(packet, me, keys.stations[me], following, times[i])
    else:
        packet = run_journey(g, keys, path, message, timestamps=times, tolerance=tolerance)

    if scenario == "changed-time":
        packet = attacks.changed_timestamp(packet, 1)
    elif scenario == "changed-next":
        r = packet.records[1]
        other = next((c for c in sorted(g) if c not in (r.next, r.station, r.prev)), END)
        packet = attacks.changed_next(packet, 1, other)
    elif scenario == "missing-stamp":
        packet = attacks.remove_stamp(packet, 1)
    elif scenario == "missing-last":
        packet = attacks.remove_stamp(packet, -1)
    elif scenario == "reordered-stamps":
        packet = attacks.swap_stamps(packet, 0, 1)
    elif scenario == "invalid-stamp":
        packet = attacks.invalid_stamp_signature(packet, 1)
    elif scenario == "changed-message":
        packet = attacks.damaged_ciphertext(packet)
    elif scenario == "changed-tag":
        packet = attacks.damaged_tag(packet)

    if passport_json is not None:
        target = Path(passport_json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(serialize_json(packet), encoding="utf-8")
    data = serialize(packet)
    for _ in range(2 if scenario == "replay" else 1):
        yield receive(data, keys.mohsen.exchange, keys.public, g, seen, tolerance=tolerance, k=k)
