"""Synthetic recovery study for #180 and #183. No node or network required."""

import argparse
from functools import lru_cache
from math import floor, log
from statistics import median

DAY = 86_400
K = 2_629_800
MASK = (1 << 64) - 1
ANCHOR = 1 << 200
MAX_TARGET = 1 << 252
FLOORS = (10, 30, 45, 50, 51, 52, 53, 54, 60)


def draws(i):
    """SplitMix64 with paired streams across scenarios, open-interval uniform."""
    state = 0xCAFE260000 + 3100013 * i
    while True:
        state = (state + 0x9E3779B97F4A7C15) & MASK
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
        z ^= z >> 31
        yield -log(((z >> 12) + 0.5) * 2**-52)


def debit(blocks):
    """One hypothetical 50-unit allocation, eligible in block one."""
    return min(50, 5 * ((blocks + 359) // 360))


def saturated_blocks(first, pace, horizon):
    # After a full 180-day credit, even charging every block 120 seconds
    # leaves at least 48 half-lives of drift throughout the week.
    if pace not in FLOORS or not 0 < horizon <= 7 * DAY or first < 1:
        raise ValueError("outside the proven floor-bound scenario")
    return max(0, 1 + floor((horizon - first) / pace))


def sensitivity(pace):
    counts = [saturated_blocks(max(1, 12000 * next(draws(i))), pace, 2 * DAY)
              for i in range(1500)]
    amounts = list(map(debit, counts))
    return (pace, len(counts), median(counts), median(amounts),
            sum(v > 20 for v in amounts), amounts.count(50))


@lru_cache(maxsize=65536)
def target(drift):
    """Study range only. Q16 ASERT polynomial, then compact truncation."""
    shift, remainder = divmod(drift, 2 * DAY)
    if shift >= 52:
        return MAX_TARGET
    if shift < -7:
        raise ValueError("outside study range")
    x = (remainder << 16) // (2 * DAY)
    poly = 195766423245049 * x + 971821376 * x**2 + 5127 * x**3
    raw = (65536 + ((poly + (1 << 47)) >> 48)) << (184 + shift)
    # Leave the sign bit of the leading compact byte clear.
    drop = 8 * ((raw.bit_length() + 8) // 8 - 3)
    return (raw >> drop) << drop


def week(i, capped, fraction, isolated):
    """Elapsed seconds from restoration. Forced prefix blocks precede time zero."""
    gap = 180 * DAY // (isolated + 1)
    limit = 7 * DAY if capped else 200 * DAY  # nonbinding in this horizon
    drift = isolated * (min(gap, limit) - 120)
    previous = -gap
    clock = 0
    count = count48 = 0
    maturity = None
    for draw in draws(i):
        t = target(drift)
        clock += max(10 if count else 1, draw * 120 * ANCHOR / t / fraction)
        if clock > 7 * DAY:
            break
        count += 1
        if count == 1:
            first = clock
            if not capped and not isolated:
                return (saturated_blocks(first, 10, 2 * DAY),
                        saturated_blocks(first, 10, 7 * DAY),
                        2 if first + 7200 <= 7 * DAY else None)
        if clock <= 2 * DAY:
            count48 += 1
        if count == 721:
            maturity = (clock - first) / 3600
        drift += min(int(clock) - previous, limit) - 120
        previous = int(clock)
    return count48, count, maturity


def supply(height):
    return 2_100_000_000_000_000 * height // (height + K)


def controls():
    print("cap_days,capacity,isolated,n,median_blocks48,full50,matured,median_hours_if_mature,median_week_ratio")
    for capped, fraction, isolated in [(False, .01, 0), (True, .01, 0),
                                       (True, 1, 0), (True, 1, 1), (True, 1, 2)]:
        n = 1500 if fraction == .01 else 600
        h = K + isolated
        nominal = supply(h + 5040) - supply(h)
        paths = [week(i, capped, fraction, isolated) for i in range(n)]
        times = [m for _, _, m in paths if m is not None]
        ratios = [(supply(h + blocks) - supply(h)) / nominal for _, blocks, _ in paths]
        print(7 if capped else 0, fraction, isolated, n, median(x for x, _, _ in paths),
              sum(debit(x) == 50 for x, _, _ in paths), len(times),
              round(median(times), 3) if times else "NA", round(median(ratios), 4), sep=",")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controls", action="store_true", help="also run slower weekly paths")
    args = parser.parse_args()
    print("floor_seconds,n,median_blocks48,median_debit,over20,full50")
    for seconds in FLOORS:
        print(*sensitivity(seconds), sep=",")
    if args.controls:
        controls()
