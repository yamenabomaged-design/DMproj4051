from collections.abc import Sequence
from dataclasses import dataclass

from .routing import Adjacency, dijkstra, has_loop, k_shortest_paths, path_time


@dataclass(frozen=True)
class Comparison:
    distance: int
    best: int
    best_path: tuple[int, ...]
    delta: int
    ratio: float | None
    rank: int | None
    elapsed: int
    delay: int
    loop: bool


def compare(g: Adjacency, path: Sequence[int], timestamps: Sequence[int], k: int = 10) -> Comparison:
    if len(timestamps) != len(path):
        raise ValueError("one timestamp per station is required")
    distance = path_time(g, path)
    best, best_path = dijkstra(g, path[0], path[-1])
    routes = k_shortest_paths(g, path[0], path[-1], k)
    rank = next((i for i, (_, p) in enumerate(routes, 1) if p == list(path)), None)
    elapsed = timestamps[-1] - timestamps[0]
    return Comparison(distance=distance, best=best, best_path=tuple(best_path),
                      delta=distance - best, ratio=distance / best if best else None,
                      rank=rank, elapsed=elapsed, delay=elapsed - distance,
                      loop=has_loop(path))
