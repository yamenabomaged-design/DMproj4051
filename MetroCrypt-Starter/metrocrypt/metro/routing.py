import heapq
from collections import deque
from collections.abc import Iterable, Mapping, Sequence


Adjacency = Mapping[int, Mapping[int, int]]
Route = tuple[int, list[int]]


def path_time(g: Adjacency, path: Sequence[int]) -> int:
    if not path or any(v not in g for v in path):
        raise ValueError("path must contain known stations")
    total = 0
    for a, b in zip(path, path[1:]):
        if b not in g[a]:
            raise ValueError(f"no edge {a}-{b}")
        total += g[a][b]
    return total


def dijkstra(g: Adjacency, src: int, dst: int, banned_edges: Iterable[tuple[int, int]] = (),
             banned_nodes: Iterable[int] = ()) -> Route | None:
    if src not in g or dst not in g:
        raise ValueError("unknown station")
    banned_edges, banned_nodes = set(banned_edges), set(banned_nodes)
    if src in banned_nodes or dst in banned_nodes:
        return None
    dist, previous = {src: 0}, {}
    queue = [(0, src)]
    while queue:
        d, u = heapq.heappop(queue)
        if d > dist[u]:  # ورودی قدیمی صف
            continue
        if u == dst:
            path = [dst]
            while path[-1] != src:
                path.append(previous[path[-1]])
            return d, path[::-1]
        for v, weight in g[u].items():
            if v in banned_nodes or (u, v) in banned_edges:
                continue
            if v not in dist or d + weight < dist[v]:
                dist[v], previous[v] = d + weight, u
                heapq.heappush(queue, (d + weight, v))
    return None


def k_shortest_paths(g: Adjacency, src: int, dst: int, k: int) -> list[Route]:
    if type(k) is not int or k < 0:
        raise ValueError("k must be a non-negative integer")
    first = dijkstra(g, src, dst)
    if k == 0 or first is None:
        return []
    found = [first]
    candidates, queued = [], {tuple(first[1])}
    while len(found) < k:
        last = found[-1][1]
        for i in range(len(last) - 1):
            root = last[:i + 1]
            banned_edges = {(p[i], p[i + 1]) for _, p in found if p[:i + 1] == root}
            spur = dijkstra(g, root[-1], dst, banned_edges, root[:-1])
            if spur is None:
                continue
            path = root[:-1] + spur[1]
            if tuple(path) not in queued:
                queued.add(tuple(path))
                heapq.heappush(candidates, (path_time(g, path), path))
        if not candidates:
            break
        found.append(heapq.heappop(candidates))
    return found


def bfs(g: Adjacency, src: int, dst: int) -> list[int] | None:
    if src not in g or dst not in g:
        raise ValueError("unknown station")
    previous = {src: None}
    queue = deque([src])
    while queue:
        u = queue.popleft()
        if u == dst:
            path = []
            while u is not None:
                path.append(u)
                u = previous[u]
            return path[::-1]
        for v in g[u]:
            if v not in previous:
                previous[v] = u
                queue.append(v)
    return None


def bridges(g: Adjacency) -> list[tuple[int, int]]:
    tin, low, result = {}, {}, []

    def visit(u, parent):
        tin[u] = low[u] = len(tin)
        for v in g[u]:
            if v == parent:
                continue
            if v in tin:  # یال برگشتی
                low[u] = min(low[u], tin[v])
            else:
                visit(v, u)
                low[u] = min(low[u], low[v])
                if low[v] > tin[u]:
                    result.append((min(u, v), max(u, v)))

    for vertex in g:
        if vertex not in tin:
            visit(vertex, None)
    return sorted(result)


def has_loop(path: Sequence[int]) -> bool:
    return len(set(path)) != len(path)
