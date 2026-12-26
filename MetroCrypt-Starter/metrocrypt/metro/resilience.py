"""Optional exercise on edge-disjoint routes and single-edge failures."""

from collections.abc import Sequence
from dataclasses import dataclass
from itertools import combinations

from .routing import Adjacency, Route, has_loop, k_shortest_paths, path_time


@dataclass(frozen=True)
class ResilienceSearch:
    """Yen's candidate count and the selected (primary, backup) pair, if any."""

    candidate_count: int
    pair: tuple[Route, Route] | None


@dataclass(frozen=True)
class FailureAnalysis:
    """Availability in input order and the fastest surviving (seconds, path)."""

    primary_available: bool
    backup_available: bool
    fastest: Route


def are_edge_disjoint(g: Adjacency, first: Sequence[int], second: Sequence[int]) -> bool:
    """Test whether two loopless paths share an undirected edge.

    Both paths must contain at least two valid station codes and use existing
    hops from the same source to the same destination in that order. Raise
    ValueError for invalid paths. Shared vertices are allowed, and identical
    valid paths return False.
    """
    edge_sets = []
    for path in (first, second):
        if len(path) < 2 or any(type(v) is not int for v in path) or has_loop(path):
            raise ValueError("invalid path")
        path_time(g, path)
        edge_sets.append({frozenset(hop) for hop in zip(path, path[1:])})
    if first[0] != second[0] or first[-1] != second[-1]:
        raise ValueError("paths must share source and destination")
    return not edge_sets[0] & edge_sets[1]


def find_resilient_pair(g: Adjacency, src: int, dst: int, k: int) -> ResilienceSearch:
    """Select an edge-disjoint pair among up to k candidates returned by Yen.

    Minimize total nominal seconds, then the larger individual time. Within
    each pair order routes by (time, station-code sequence), primary first.
    Break remaining pair ties by the ordered pair of station-code sequences.

    Return the actual candidate count with pair=None for zero routes, one
    candidate, or multiple candidates without a feasible pair. The result
    describes only the candidates returned by Yen. Raise ValueError for
    unknown or identical endpoints, invalid station codes, or k other than
    a positive integer. Boolean values are invalid as codes or as k.
    """
    if any(type(v) is not int or v not in g for v in (src, dst)) or src == dst:
        raise ValueError("invalid endpoints")
    if type(k) is not int or k < 1:
        raise ValueError("k must be a positive integer")
    routes = k_shortest_paths(g, src, dst, k)
    # مرتب‌سازی (زمان، کدها) تضمین می‌کند مسیر اصلی همیشه اول باشد
    pairs = [(p, b) for p, b in combinations(sorted(routes), 2)
             if are_edge_disjoint(g, p[1], b[1])]
    best = min(pairs, default=None,
               key=lambda x: (x[0][0] + x[1][0], x[1][0], x[0][1], x[1][1]))
    return ResilienceSearch(len(routes), best)


def evaluate_single_failure(g: Adjacency, primary: Sequence[int],
                            backup: Sequence[int], failed_edge: tuple[int, int]) -> FailureAnalysis:
    """Evaluate the two supplied routes after a hypothetical undirected failure.

    Raise ValueError unless the routes form a valid edge-disjoint pair and
    failed_edge names an existing edge with distinct endpoints. Either edge
    orientation is valid. The flags refer to the supplied routes. Pick the
    surviving route with the least nominal time measured on g, using the
    lexicographically smaller station-code sequence for equal times.
    The graph is read-only throughout the analysis.
    """
    if not are_edge_disjoint(g, primary, backup):
        raise ValueError("routes are not edge-disjoint")
    if (len(failed_edge) != 2 or any(type(v) is not int for v in failed_edge)
            or failed_edge[1] not in g.get(failed_edge[0], {})):
        raise ValueError("failed edge does not exist")
    failed = frozenset(failed_edge)
    up = [all(frozenset(hop) != failed for hop in zip(p, p[1:])) for p in (primary, backup)]
    fastest = min((path_time(g, p), list(p)) for p, ok in zip((primary, backup), up) if ok)
    return FailureAnalysis(up[0], up[1], fastest)
