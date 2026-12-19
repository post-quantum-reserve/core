"""Synthetic replay for RFC-003 / #189. No network, signatures or native funds.

Assume authenticated, immutable replies to one request with identical terms.
A reply is (seller, price), with None an explicit decline. Missing evidence
returns None. An evidenced empty set is distinct from missing evidence.
"""
from collections import Counter
from itertools import combinations, permutations, product
from math import inf
import unittest


INVITED = frozenset("ABXY")
OFFERS = (("A", 6000), ("B", 5900), ("X", 4000), ("Y", 3900))
EXTRA = ("Z", 3700)  # Additional eligible storage seller only for the open venue.
CLOSE = 10  # The buyer requires a confirmation round strictly below 10.


def unique_replies(replies):
    distinct = frozenset(replies)
    if len({seller for seller, _ in distinct}) != len(distinct):
        return None  # Two different final replies from one seller.
    return distinct


def invited_replies(replies):
    """Direct and forwarded evidence have the same requirements."""
    scoped = unique_replies(r for r in replies if r[0] in INVITED)
    if scoped is None or {s for s, _ in scoped} != INVITED:
        return None
    return scoped


def board_replies(logs):
    """Replay only the timestamp bounds of DISC 2025 pod-core, Algorithm 3.

    Assume one authenticated, gap-free prefix per observer, already checked
    for monotonic time and unique votes. Six observers, one Byzantine fault
    budget, zero additional omission faults, five votes to confirm. The
    median of the lowest five after padding with zero is the second lowest
    of six. The upper bound is symmetrically the second highest.
    """
    views = {}
    for observer, through, entries in logs:
        if observer not in range(6):
            return None
        view = (through, {reply: t for t, reply in entries})
        if views.setdefault(observer, view) != view:
            return None  # Conflicting exports for the same snapshot.
    prefixes = [views.get(i, (0, {})) for i in range(6)]
    if sorted(t for t, _ in prefixes)[1] < CLOSE:
        return None  # An unseen submission could still qualify.
    timely = []
    for reply in {r for _, votes in prefixes for r in votes}:
        lower = sorted(votes.get(reply, t) for t, votes in prefixes)[1]
        upper = sorted(votes.get(reply, inf) for _, votes in prefixes)[-2]
        if upper < CLOSE:
            timely.append(reply)
        elif lower < CLOSE:
            return None  # Buyer policy: abstain when bounds straddle close.
    return unique_replies(timely)


def best(replies):
    """Lowest net buyer debit including one fee, then seller IDs."""
    if replies is None:
        return "unknown"
    prices = {s: p for s, p in replies if p is not None}
    pairs = ((prices[a] + prices[b] + 100, a + b)
             for a, b in product("AB", "XYZ") if a in prices and b in prices)
    return min((pair for pair in pairs if pair[0] <= 10100), default="no purchase")


def log(observer, replies=OFFERS, *, through=CLOSE, extra=()):
    return observer, through, tuple((9, r) for r in replies) + extra


class ProcurementReplay(unittest.TestCase):
    def test_arrival_order(self):
        for order in permutations(OFFERS):
            self.assertEqual(best(invited_replies(order)), (9900, "BY"))
            self.assertEqual(best(board_replies(log(i, order) for i in range(6))),
                             (9900, "BY"))

    def test_every_subset_of_forwarded_replies(self):
        # Only the full set covers the four invitations, even if BY is visible.
        for n in range(5):
            for records in combinations(OFFERS, n):
                expected = (9900, "BY") if n == 4 else "unknown"
                self.assertEqual(best(invited_replies(records)), expected)

    def test_receipt_alone_cannot_distinguish_two_histories(self):
        visible = (("A", 6000), ("X", 4000))
        self.assertEqual(best(visible), (10100, "AX"))
        self.assertEqual(best(invited_replies(visible)), "unknown")
        declines = visible + (("B", None), ("Y", None))
        self.assertEqual(best(invited_replies(declines)), (10100, "AX"))
        self.assertEqual(best(invited_replies(OFFERS)), (9900, "BY"))

    def test_duplicate_conflict_empty_tie_and_cap(self):
        self.assertEqual(best(invited_replies(OFFERS * 2)), (9900, "BY"))
        self.assertEqual(best(invited_replies(OFFERS + (("A", None),))), "unknown")
        self.assertEqual(best(invited_replies((s, None) for s in INVITED)), "no purchase")
        self.assertEqual(best((("A", 6001), ("X", 4000))), "no purchase")
        tied = (("A", 5900), ("B", 5900), ("X", 3900), ("Y", 3900))
        self.assertEqual(best(invited_replies(tied)), (9900, "AX"))

    def test_same_records_different_scope(self):
        five = OFFERS + (EXTRA,)
        self.assertEqual(best(invited_replies(five)), (9900, "BY"))
        self.assertEqual(best(board_replies(log(i, five) for i in range(6))),
                         (9700, "BZ"))

    def test_cutoff_and_disagreement(self):
        # Each observer records Z just before close or exactly at close.
        results = Counter()
        for rounds in product((9, 10), repeat=6):
            logs = [log(i, extra=((t, EXTRA),)) for i, t in enumerate(rounds)]
            result = best(board_replies(logs))
            early = rounds.count(9)
            expected = "unknown"
            if early >= 5:
                expected = (9700, "BZ")
            elif early <= 1:
                expected = (9900, "BY")
            self.assertEqual(result, expected, rounds)
            results[result] += 1
        # All six or any five agree in each direction. 64 - 2*(1+6) split.
        self.assertEqual(results, {(9700, "BZ"): 7, (9900, "BY"): 7, "unknown": 50})

    def test_each_bid_can_have_different_observers(self):
        # Every bid has five early votes. No five entire logs agree.
        logs = [log(i, OFFERS[:i] + OFFERS[i + 1:]) for i in range(6)]
        self.assertEqual(best(board_replies(logs)), (9900, "BY"))
        # Losing A is now uncertain. Even a correct price cannot vouch for coverage.
        logs[5] = log(5, OFFERS[1:])
        self.assertEqual(best(board_replies(logs)), "unknown")
        for possible_set in (OFFERS, OFFERS[1:]):
            self.assertEqual(best(possible_set), (9900, "BY"))

    def test_missing_vote_is_bounded_by_the_latest_round_seen(self):
        # One early vote and five prefixes at close exclude Z. If one
        # prefix is stale, the unseen set is still closed but Z is unresolved.
        data = [log(0, OFFERS + (EXTRA,))] + [log(i) for i in range(1, 6)]
        self.assertEqual(best(board_replies(data)), (9900, "BY"))
        data[5] = log(5, through=9)
        self.assertEqual(best(board_replies(data)), "unknown")

    def test_partial_duplicate_and_conflicting_observations(self):
        four = [log(i) for i in range(4)]
        self.assertEqual(best(board_replies(four + [log(4)])), (9900, "BY"))
        for tail in ([log(4, through=9)], [log(3)] * 5, [log(6)],
                     [log(4), log(4, OFFERS + (EXTRA,))]):
            self.assertEqual(best(board_replies(four + tail)), "unknown")
        self.assertEqual(best(board_replies(log(i, ()) for i in range(6))),
                         "no purchase")

    def test_better_quote_cannot_recall_a_released_payment(self):
        # Assume both purchases have all signatures. Each seller has one input.
        # This checks only input overlap on a single history, not settlement.
        old = ({"P", "A", "X"}, 10100)
        for funding, ceiling in (("P", 10100), ("Q", 20000)):
            new = ({funding, "B", "Y"}, 9900)
            debits = [0, old[1], new[1]]
            if old[0].isdisjoint(new[0]):
                debits.append(old[1] + new[1])
            self.assertEqual(max(debits), ceiling)


if __name__ == "__main__":
    unittest.main()
