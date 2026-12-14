"""Replay measured compute samples under explicit, hypothetical delivery assumptions."""

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass
from math import ceil, isfinite
from statistics import median
import sys


@dataclass(frozen=True)
class Route:
    node_ms: float
    direct_ms: float | None
    mbps: float
    display_ms: float = 30
    lookup_ms: float = 0
    copies: int = 1

    def __post_init__(self):
        times = [self.node_ms, self.display_ms, self.lookup_ms]
        if self.direct_ms is not None:
            times.append(self.direct_ms)
        if (any(t < 0 or not isfinite(t) for t in times)
                or not isfinite(self.mbps) or self.mbps <= 0 or self.copies not in (1, 2)):
            raise ValueError("invalid delivery assumptions")

    def pending(self, size, sender, receiver):
        first = self.node_ms if self.direct_ms is None else min(self.node_ms, self.direct_ms)
        upload = self.copies * size * 0.008 / self.mbps
        return sender + upload + first + self.lookup_ms + receiver + self.display_ms


# Total path delays after upload, without receiver checks or display.
ROUTES = {
    "node": Route(350, None, 10),
    "warm": Route(350, 100, 10, copies=2),
    "near": Route(350, 20, 10, copies=2),
    "unavailable": Route(350, None, 10, copies=2),
    "lookup": Route(350, 100, 10, lookup_ms=250, copies=2),
    "slow-link": Route(350, 100, 1, copies=2),
}


def summarize(rows, routes):
    samples = defaultdict(list)
    seen = set()
    for row in rows:
        profile, workers = row["schemes"], int(row["workers"])
        key = profile, workers, int(row["trial"])
        size = int(row["wire_bytes"])
        sender, receiver = float(row["sender_ms"]), float(row["receiver_ms"])
        if (not profile or set(profile) - set("12") or len(profile) > 4
                or workers not in (1, len(profile)) or size != 98 + 7930 * len(profile)
                or key in seen or key[2] < 1
                or any(not isfinite(t) or t < 0 for t in (sender, receiver))):
            raise ValueError("invalid or duplicate sample")
        seen.add(key)
        for name, route in routes.items():
            samples[profile, workers, name].append(route.pending(size, sender, receiver))
    if not samples:
        raise ValueError("no samples")
    for key, values in samples.items():
        n = len(values)
        yield (*key, n, round(median(values), 1), round(sorted(values)[ceil(.95*n)-1], 1),
               sum(t < 1000 for t in values))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples")
    parser.add_argument("--direct-ms", type=float)
    parser.add_argument("--node-ms", type=float, default=350)
    parser.add_argument("--mbps", type=float, default=10)
    parser.add_argument("--display-ms", type=float, default=30)
    parser.add_argument("--lookup-ms", type=float, default=0)
    parser.add_argument("--custom", action="store_true",
                        help="use specified delays instead of the preset matrix")
    args = parser.parse_args()
    if not args.custom and len(sys.argv) != 2:
        parser.error("add --custom to change the preset matrix")
    routes = ROUTES
    if args.custom:
        routes = {"custom": Route(args.node_ms, args.direct_ms, args.mbps,
                                  args.display_ms, args.lookup_ms,
                                  1 if args.direct_ms is None else 2)}
    with open(args.samples, newline="", encoding="utf-8") as stream:
        out = csv.writer(sys.stdout, lineterminator="\n")
        out.writerow(["schemes", "workers", "route", "n", "p50_ms", "p95_ms", "under_1s"])
        out.writerows(summarize(csv.DictReader(stream), routes))
