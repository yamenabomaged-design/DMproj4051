import argparse
import sys
from pathlib import Path

from ..crypto.keys import generate_keys
from ..crypto.schnorr_toy import P, Q, G, ToySigner, diffie_hellman, verify
from ..metro.graph import DEFAULT_MAP, DEFAULT_TRANSFER_SECONDS, Graph, load_graph
from .scenarios import SCENARIOS, simulate
from .verifier import REJECTED, Report


def _toy() -> None:
    a, b, shared = diffie_hellman(23, 5, 6, 15)
    print(f"Diffie-Hellman: A={a} B={b} K={shared}")
    print(f"Schnorr example: 2^6 mod 23 = {pow(2, 6, 23)} = 9*8^4 mod 23 = {9 * 8 ** 4 % 23}")
    signer = ToySigner(3)
    signatures = [signer.sign(f"message {i}".encode()) for i in range(Q - 1)]
    valid = all(verify(signer.y, f"message {i}".encode(), s) for i, s in enumerate(signatures))
    print(f"signatures valid: {valid}, unique commitments: {len({r for r, _ in signatures})}")


def _print_report(report: Report, g: Graph) -> None:
    def names(path):
        return " -> ".join(g.stations[c].label if c in g.stations else str(c) for c in path)

    print(f"status: {report.status}")
    if report.path:
        print(f"path: {names(report.path)}")
    c = report.comparison
    if c:
        ratio = "undefined" if c.ratio is None else f"{c.ratio:.3f}"
        print(f"best path: {names(c.best_path)}")
        print(f"D*={c.best}  D={c.distance}  delta={c.delta}  ratio={ratio}  rank={c.rank}")
        print(f"elapsed={c.elapsed}  delay={c.delay}")
        if c.loop:
            print("warning: loop (repeated station)")
        if c.delay > 0:
            print(f"warning: delay of {c.delay} seconds")
    if report.errors:
        print("findings: " + ", ".join(map(str, report.errors)))
        print(f"first bad record: {report.first_bad_record}")
        print(f"error count: {len(report.errors)}")
    elif report.message is not None:
        print(f"message: {report.message}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="metrocrypt", description="Encrypted metro travel passport")
    parser.add_argument("command", nargs="?", choices=["passport"])
    parser.add_argument("--graph", default=DEFAULT_MAP)
    parser.add_argument("--from", dest="src")
    parser.add_argument("--to", dest="dst")
    parser.add_argument("--message", default="سلام محسن!")
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--tolerance", type=int, default=1)
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--transfer-seconds", type=int, default=DEFAULT_TRANSFER_SECONDS)
    parser.add_argument("--close-edge", nargs=2, metavar=("A", "B"))
    parser.add_argument("--list-stations", action="store_true")
    parser.add_argument("--public-keys", type=Path)
    parser.add_argument("--passport-json", type=Path)
    parser.add_argument("--toy", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return int(stop.code or 0)
    try:
        if args.toy:
            _toy()
            return 0
        if args.tolerance < 0 or args.k < 1:
            raise ValueError("tolerance must be >= 0 and k must be >= 1")
        g = load_graph(args.graph, transfer_seconds=args.transfer_seconds)
        if args.list_stations:
            for code, station in g.stations.items():
                print(f"{code:5}  {station.label:35} {station.name}")
            return 0
        if args.src is None or args.dst is None:
            raise ValueError("--from and --to are required")
        src, dst = g.resolve(args.src), g.resolve(args.dst)
        edge = tuple(map(g.resolve, args.close_edge)) if args.close_edge else None
        keys = generate_keys(g, args.public_keys)
        rejected = False
        for report in simulate(g, keys, src, dst, args.message, args.scenario, k=args.k,
                               tolerance=args.tolerance, close_edge=edge,
                               passport_json=args.passport_json):
            _print_report(report, g)
            rejected |= report.status == REJECTED
        return 1 if rejected else 0
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
