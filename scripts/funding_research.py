"""Off-consensus #152 comparisons. See funding_research.md for conventions."""
import argparse
import csv
from itertools import product
from math import exp, fsum, sqrt
from statistics import pstdev
import sys

from compare_emission import CAP, YEAR, frontier

COIN = 100_000_000
C = CAP / COIN
YEARS = (1, 10, 25, 50, 75, 100, 125, 150, 200, 500, 1000)
# (name, annual fixed units, annual proportional rate)
POLICIES = (
    ("cap", 0, 0),
    ("fixed6574.5", YEAR * .025, 0),
    ("fixed13149", YEAR * .05, 0),
    ("fixed21000", 21_000, 0),
    ("10bp", 0, .001),
    ("20bp", 0, .002),
    ("25bp", 0, .0025),
)


def schedules(k, fixed, rate):
    """Yield year-end balances under both calendars, sharing the capped path."""
    if fixed:
        switch = sqrt(C * k / fixed) - k
    elif rate:
        switch = (sqrt(k*k + 4*k/rate) - k) / 2
    else:
        switch = None
    if switch is not None:
        at_switch = C * switch / (switch + k)
    annual = previous_cap = 0
    for year in range(1, max(YEARS) + 1):
        cap = frontier(year * YEAR, k) / COIN
        minimum = max(fixed, annual * rate)
        if cap - previous_cap >= minimum:
            annual = cap
        else:
            annual += minimum
        previous_cap = cap
        continuous = cap
        if switch is not None and year > switch:
            elapsed = year - switch
            continuous = at_switch * exp(rate * elapsed) + fixed * elapsed
        yield year, annual, continuous, switch


def comparisons():
    yield ("calendar", "K", "policy", "year", "continuous_switch", "supply",
           "annual_units", "opening_bp", "closing_bp", "retained_since_25",
           "fee_gap_5bp", "fee_gap_10bp", "fee_gap_20bp")
    for k, (name, fixed, rate) in product((10, 15, 25), POLICIES):
        previous = (0, 0)
        for year, annual, continuous, switch in schedules(k, fixed, rate):
            current = (annual, continuous)
            if year == 25:
                reference = current
            if year in YEARS:
                for j, mode in enumerate(("annual", "continuous")):
                    start, end = previous[j], current[j]
                    delta = end - start
                    bp = 10_000 * delta / end
                    yield (mode, k, name, year, switch if j else None, end, delta,
                           10_000 * delta / start if start else None, bp,
                           reference[j] / end if year >= 25 else None,
                           *(max(0, target - bp) for target in (5, 10, 20)))
            previous = current


def sensitivity():
    """Original 13,200 income cases plus two additional annual amounts."""
    yield ("calendar", "K", "policy", "year", "fee_model", "fees_bp",
           "discount_fraction", "income_bp_of_cap", "cap_income_bp",
           "difference_bp", "income_bp_of_own", "equal_income_discount")
    capped = {}
    data = iter(comparisons())
    next(data)
    for row in data:
        mode, k, policy, year = row[:4]
        key = (mode, k, year)
        i = row[8]
        if policy == "cap":
            capped[key] = i
        c = capped[key]
        discounts = (0,) if policy == "cap" else (0, .025, .05, .10, .25, .50)
        for fee, discount in product((0, .5, 3, 8), discounts):
            value = 1 - discount
            for rule in ("equal_amount", "equal_yield"):
                scaled = rule == "equal_yield"
                income = i * value + (fee * value if scaled else fee)
                equal = (i - c) / (i + fee if scaled else i)
                yield (*row[:4], rule, fee, discount, income, c + fee,
                       income - (c + fee), income / value, equal)


def payout_ledger(fees, window):
    """Yield each payout and outstanding balance through the final installment."""
    # Keep integer receipts in units of 1/window until reporting.
    total = balance = 0
    for j in range(len(fees) + window - 1):
        if j < len(fees):
            total += fees[j]
            balance += fees[j] * window
        if j >= window:
            total -= fees[j-window]
        balance -= total
        yield total / window, balance / window


def payouts(fees, window):
    """Equal installments beginning at receipt, including the full run-off."""
    for paid, _ in payout_ledger(fees, window):
        yield paid


def timing():
    yield ("profile", "window", "received", "paid_in_period", "closing_balance",
           "paid_after_period", "raw_sd", "payout_sd_in_period", "zero_periods")
    profiles = {
        "smooth": [1] * 10000,
        "intermittent": ([10] + [0] * 9) * 1000,
        "clustered": ([0] * 900 + [10] * 100) * 10,
    }
    for name, fees in profiles.items():
        for window in (1, 10, 100, 2016):
            paid, balances = zip(*payout_ledger(fees, window))
            inside = paid[:len(fees)]
            yield (name, window, sum(fees), fsum(inside), balances[len(fees)-1],
                   fsum(paid[len(fees):]), pstdev(fees), pstdev(inside), inside.count(0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--income", action="store_true", help="valuation sensitivities")
    group.add_argument("--timing", action="store_true", help="synthetic fee timing CSV")
    args = parser.parse_args()
    csv.writer(sys.stdout, lineterminator="\n").writerows(
        timing() if args.timing else sensitivity() if args.income else comparisons())
