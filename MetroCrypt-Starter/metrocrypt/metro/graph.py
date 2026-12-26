import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


DEFAULT_MAP = Path(__file__).resolve().parents[2] / "data" / "tehran_metro.json"
DEFAULT_TRANSFER_SECONDS = 60
NO_STATION = 0
END = 0xFFFF


@dataclass(frozen=True)
class Station:
    id: str
    name: str
    line: str | None = None

    @property
    def label(self) -> str:
        return self.id if self.line is None else f"{self.id}@{self.line}"


class Graph(dict[int, dict[int, int]]):
    def __init__(self, stations: Mapping[int, Station]):
        # برای هر ایستگاه (حتی منزوی) یک فهرست مجاورت خالی
        super().__init__({code: {} for code in stations})
        self.stations = dict(stations)
        self.codes = {s.label: code for code, s in self.stations.items()}

    def add_edge(self, a: int, b: int, seconds: int) -> None:
        if a not in self or b not in self:
            raise ValueError(f"unknown station in edge {a}-{b}")
        if a == b:
            raise ValueError("self edges are not allowed")
        if b in self[a]:
            raise ValueError(f"duplicate edge {a}-{b}")
        # گراف بدون جهت است؛ وزن در هر دو جهت ثبت می‌شود
        self[a][b] = self[b][a] = positive_seconds(seconds)

    def resolve(self, value: str) -> int:
        text = str(value).strip()
        if text.isascii() and text.isdigit():
            code = int(text)
            if code in self:
                return code
        if text in self.codes:
            return self.codes[text]
        matches = [c for c, s in self.stations.items() if s.id == text]
        if len(matches) == 1:
            return matches[0]
        if matches:
            options = ", ".join(self.stations[c].label for c in matches)
            raise ValueError(f"ambiguous station {value!r}; use one of: {options}")
        raise ValueError(f"unknown station {value!r}")


def station_code(value: int) -> int:
    if type(value) is not int or not NO_STATION < value < END:
        raise ValueError(f"invalid station code: {value!r}")
    return value


def positive_seconds(value: int) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"seconds must be a positive integer: {value!r}")
    return value


def load_graph(path: str | Path | Mapping = DEFAULT_MAP, *,
               transfer_seconds: int = DEFAULT_TRANSFER_SECONDS) -> Graph:
    positive_seconds(transfer_seconds)
    if isinstance(path, Mapping):
        data = path
    else:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ValueError(f"cannot read map {path}: {error}") from error
    if not isinstance(data, Mapping) or not isinstance(data.get("edges"), list):
        raise ValueError("map must be an object with an 'edges' array")
    rows = data.get("stations", [])
    if not isinstance(rows, list):
        raise ValueError("'stations' must be an array")
    if any(isinstance(r, Mapping) for r in rows) or any(isinstance(e, Mapping) for e in data["edges"]):
        return _load_tehran(rows, data["edges"], transfer_seconds)
    return _load_numbered(rows, data["edges"])


def _load_numbered(isolated: list, edges: list) -> Graph:
    codes = [station_code(c) for c in isolated]
    if len(set(codes)) != len(codes):
        raise ValueError("duplicate station")
    for row in edges:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise ValueError(f"edge must be [a, b, seconds]: {row!r}")
        codes += [station_code(row[0]), station_code(row[1])]
    if not codes:
        raise ValueError("map has no active station")
    g = Graph({c: Station(str(c), str(c)) for c in sorted(set(codes))})
    for a, b, seconds in edges:
        g.add_edge(a, b, seconds)
    return g


def _load_tehran(rows: list, edges: list, transfer_seconds: int) -> Graph:
    stations = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("station rows must be objects")
        sid, name = row.get("id"), row.get("name")
        lines, planned = row.get("lines"), row.get("planned_lines", [])
        if not (isinstance(sid, str) and sid and "@" not in sid and isinstance(name, str)):
            raise ValueError(f"invalid station id or name: {row!r}")
        for group in (lines, planned):
            if not isinstance(group, list) or not all(isinstance(x, str) and x.isdigit() for x in group):
                raise ValueError(f"invalid lines for station {sid}")
        if sid in stations:
            raise ValueError(f"duplicate station {sid}")
        stations[sid] = (name, set(lines), set(planned))

    tracks = {}  # line -> adjacency of open tracks
    seen = set()
    for edge in edges:
        if not isinstance(edge, Mapping):
            raise ValueError("edges must be objects")
        a, b, line = edge.get("a"), edge.get("b"), edge.get("line")
        status, seconds = edge.get("status"), edge.get("min_seconds")
        if not all(isinstance(x, str) for x in (a, b, line, status)):
            raise ValueError(f"invalid edge: {edge!r}")
        if a not in stations or b not in stations or a == b:
            raise ValueError(f"invalid endpoints: {a}-{b}")
        for sid in (a, b):
            if line not in stations[sid][1] | stations[sid][2]:
                raise ValueError(f"station {sid} is not on line {line}")
        if status not in ("open", "planned"):
            raise ValueError(f"invalid status: {status!r}")
        key = (line, frozenset((a, b)))
        if key in seen:
            raise ValueError(f"duplicate track {a}-{b}")
        seen.add(key)
        positive_seconds(seconds)
        if status == "open":
            adjacency = tracks.setdefault(line, {})
            adjacency.setdefault(a, {})[b] = seconds
            adjacency.setdefault(b, {})[a] = seconds

    # ایستگاه درجه‌دوی برنامه‌ریزی‌شده حذف و دو یال آن با جمع وزن‌ها یکی می‌شود
    for line, adjacency in tracks.items():
        for sid in sorted(adjacency):
            if line in stations[sid][2] and len(adjacency[sid]) == 2:
                (a, x), (b, y) = adjacency.pop(sid).items()
                if b in adjacency[a]:
                    raise ValueError(f"duplicate track {a}-{b}")
                del adjacency[a][sid], adjacency[b][sid]
                adjacency[a][b] = adjacency[b][a] = x + y

    vertices = sorted(
        ((sid, line) for sid, (_, lines, planned) in stations.items() for line in lines
         if line not in planned or sid in tracks.get(line, {})),
        key=lambda v: (v[0], int(v[1])),
    )
    if not vertices:
        raise ValueError("map has no active station")
    g = Graph({code: Station(sid, stations[sid][0], line)
               for code, (sid, line) in enumerate(vertices, 1)})
    for line, adjacency in tracks.items():
        for a, neighbours in adjacency.items():
            for b, seconds in neighbours.items():
                if a < b:
                    g.add_edge(g.codes[f"{a}@{line}"], g.codes[f"{b}@{line}"], seconds)
    by_station = {}
    for code, station in g.stations.items():
        by_station.setdefault(station.id, []).append(code)
    for codes in by_station.values():
        for a, b in combinations(codes, 2):
            g.add_edge(a, b, transfer_seconds)
    return g


@dataclass(frozen=True)
class ClosureNotice:
    a: int
    b: int
    signature: bytes

    def body(self) -> bytes:
        return struct.pack(">HH", *sorted((station_code(self.a), station_code(self.b))))

    @classmethod
    def issue(cls, a: int, b: int, key: Ed25519PrivateKey) -> "ClosureNotice":
        return cls(a, b, key.sign(cls(a, b, b"").body()))


def apply_closure(g: Graph, notice: ClosureNotice, control_public_key: Ed25519PublicKey) -> Graph:
    # اول امضا، بعد وجود یال؛ گراف اصلی تغییر نمی‌کند
    try:
        control_public_key.verify(notice.signature, notice.body())
    except (InvalidSignature, TypeError) as error:
        raise ValueError("invalid closure signature") from error
    if notice.b not in g.get(notice.a, {}):
        raise ValueError("closure does not name an active edge")
    result = Graph(g.stations)
    for a, neighbours in g.items():
        result[a].update(neighbours)
    del result[notice.a][notice.b], result[notice.b][notice.a]
    return result
