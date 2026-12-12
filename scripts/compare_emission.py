"""Off-consensus #126 scenarios. Run python3 scripts/compare_emission.py --help.

CSV reports scheduled atoms, never actual claims, prices or security. Example:
python3 scripts/compare_emission.py --years 1 20 100 1000 1001
python3 -m unittest discover -s scripts -p test_compare_emission.py
"""
import argparse
import csv
import sys
from itertools import accumulate

YEAR = 262_980  # 365.25 days at target spacing
STEP = 16_406
CAP = 2_100_000_000_000_000
TERMINAL = 2_099_999_981_036_100
LAST = 31_909_670
TAIL = 2100 * 10**8

# Wave 2 v5.2 section 5. Each step pays one constant amount per block.
RATES = tuple((1_326_445_082 * (128 - i % 64)) >> (7 + i // 64)
              for i in range(40 * 64))
PREFIX = tuple(accumulate((0,) + tuple(r * STEP for r in RATES)))


def baseline(h):
    if h < 0:
        raise ValueError("negative height")
    i, offset = divmod(h, STEP)
    if i >= len(RATES):
        return PREFIX[-1]
    return PREFIX[i] + offset * RATES[i]


def stretch(h, factor, budget):
    """Interpolate the baseline at fractional height before a single floor."""
    q, r = divmod(h, factor)
    total = (factor - r) * baseline(q) + r * baseline(q + 1)
    return budget * total // (factor * TERMINAL)


def uniform(h, budget, years):
    end = years * YEAR
    return budget * min(h, end) // end


def hybrid(h, share, years, cap=CAP, taper=False):
    reserve = cap * share // 100
    end = years * YEAR
    t = min(h, end)
    # Optional linear decline to zero, same total and endpoint.
    slow = (reserve * t * (2 * end - t) // (end * end) if taper
            else uniform(h, reserve, years))
    return stretch(h, 1, cap - reserve) + slow


def proportional_tail(elapsed):
    """Counterfactual. Floor 1 bp each anniversary, spread over next year."""
    years, remainder = divmod(elapsed, YEAR)
    supply = TERMINAL
    for _ in range(years):
        supply += supply // 10_000
    return supply + (supply // 10_000) * remainder // YEAR


def frontier(h, years=10, *, stepped=False):
    """Floor cumulative scheduled atoms once, including for partial eras."""
    if h < 0 or years <= 0:
        raise ValueError("expected nonnegative height and positive era length")
    k = years * YEAR
    if not stepped:
        return CAP * h // (h + k)

    # Era n starts at k*(2**n - 1), lasts k*2**n blocks and issues C/2**(n+1).
    scale = 1 << ((1 + h // k).bit_length() - 1)
    duration = k * scale
    elapsed = h - k * (scale - 1)
    return CAP * (2 * duration * (scale - 1) + elapsed) // (2 * duration * scale)


def schedules(h, sweep=False):
    b = baseline(h)
    yield "wave2", b
    for factor in (2, 4, 8):
        yield f"stretch-{factor}", stretch(h, factor, CAP)
    for share in (10, 20):
        slow = CAP * share // 100
        yield f"blend-{share}", stretch(h, 1, CAP - slow) + stretch(h, 8, slow)
    yield "hyperbolic-5", frontier(h, 5)  # preserve the existing CSV label
    yield "frontier-10", frontier(h)
    yield "frontier-step-10", frontier(h, stepped=True)
    yield "uniform-10-1000", hybrid(h, 10, 1000)
    yield "matched-terminal", hybrid(h, 10, 1000, TERMINAL)
    yield "75-15-10", (stretch(h, 1, CAP * 75 // 100)
                       + uniform(h, CAP * 15 // 100, 100)
                       + uniform(h, CAP // 10, 1000))
    # These two violate the cap and are only economic comparators.
    elapsed = max(h - LAST, 0)
    yield "uncapped-fixed", b + TAIL * elapsed // YEAR
    yield "uncapped-proportional", proportional_tail(elapsed) if elapsed else b
    if sweep:
        for years in (4, 15, 20, 25):
            yield f"frontier-{years}", frontier(h, years)
        for share in (5, 10, 15, 20, 25):
            for years in (100, 250, 500, 1000, 2000):
                if (share, years) != (10, 1000):
                    yield f"uniform-{share}-{years}", hybrid(h, share, years)
                yield f"taper-{share}-{years}", hybrid(h, share, years, taper=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--years", nargs="+", type=int,
                        default=[1, 4, 12, 20, 50, 100, 200, 500, 1000, 1001])
    parser.add_argument("--sweep", action="store_true",
                        help="also vary founding period, extended share, duration and taper")
    args = parser.parse_args()
    out = csv.writer(sys.stdout, lineterminator="\n")
    if any(y < 1 or y > 10_000 for y in args.years):
        parser.error("years must be in 1..10000")
    out.writerow(["model", "year", "scheduled_atoms", "annual_atoms"])
    for year in args.years:
        h = year * YEAR
        prev = dict(schedules(h - YEAR, args.sweep))
        for name, amount in schedules(h, args.sweep):
            out.writerow([name, year, amount, amount - prev[name]])


if __name__ == "__main__":
    main()
