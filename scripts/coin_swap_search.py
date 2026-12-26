#!/usr/bin/env python3
"""Exhaustive search of a small swap model, for rule 3 of RFC 003-coin-types §6.2.

    python3 scripts/coin_swap_search.py

C holds the claim key of our coin and funded the coin on the other chain.
R holds the refund key and funded our coin. Our coin is spent by the claim
(C, with the secret), the refund (R, late) or the joint path. The other coin is
claimed by R with the secret or taken back late by C.

The honest side follows the wallet rules and misses no deadline. The other side
does whatever both chains allow. A loss is an end in which it holds both coins.
Heights are abstract. Reorganizations, blocked claims and fees are not modelled:
the timing of a swap (#715) is about those.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple

LAST = 12  # the search stops here, after both deadlines


class State(NamedTuple):
    height: int = 0
    ours: str = "open"  # who got our coin
    other: str = "open"  # who got the other coin
    known: bool = False  # the secret was shown
    exit_signed: bool = False  # C signed a joint spend that pays R
    payout_signed: bool = False  # R signed a joint spend that pays C
    claiming: bool = False  # C's claim waits for the next block


class Rule(NamedTuple):
    name: str
    may_sign: Callable[[str, str, State], bool]  # (who, maker, state): sign the joint path?
    show_after_exit: bool  # may C still show the secret after giving up the claim?


def _sign_until_known(who: str, maker: str, s: State) -> bool:
    return not s.known


def _sign_when_safe(who: str, maker: str, s: State) -> bool:
    if who == "C":
        return (maker == "C" and not s.known) or s.other == "C"
    return s.other == "R"


FIRST_DRAFT = Rule("FIRST_DRAFT", _sign_until_known, True)
JOINT_RULE = Rule("JOINT_RULE", _sign_when_safe, False)  # RFC §6.2 rule 3


def find_loss(honest: str, maker: str, rule: Rule) -> list[str] | None:
    """The moves of the shortest loss for the `honest` side, or None."""
    # The side that made the secret has to face the longer lock.
    ours_until, other_until = (6, 9) if maker == "C" else (9, 6)
    cheat = "R" if honest == "C" else "C"
    start = State()
    seen, queue = {start}, [(start, [])]
    for s, log in queue:
        if s.ours == s.other == cheat:
            return log
        moves: list[tuple[str, State]] = []
        urgent = False  # the honest side acts before the next block

        def move(who: str, text: str, *, at_once: bool = False, **change) -> None:
            nonlocal urgent
            urgent |= at_once and who == honest
            moves.append((f"height {s.height}: {who} {text}", s._replace(**change)))

        if s.ours == "open":
            if not s.exit_signed and (honest != "C" or rule.may_sign("C", maker, s)):
                move("C", "signs a joint spend that pays R", exit_signed=True)
            if not s.payout_signed and (honest != "R" or rule.may_sign("R", maker, s)):
                move("R", "signs a joint spend that pays C", payout_signed=True)
            if s.payout_signed:
                move("C", "completes the joint spend", ours="C")
            if s.exit_signed:
                move("R", "completes the joint spend", ours="R")
            if s.height >= ours_until:
                move("R", "takes the refund", ours="R", at_once=True)
            can_claim = not s.claiming and (maker == "C" or s.known)
            if can_claim and honest == "C" and not s.known:
                can_claim = s.height <= ours_until - 3
                if not rule.show_after_exit:
                    can_claim &= not s.exit_signed
            if can_claim:
                move("C", "claims", known=True, claiming=True, at_once=s.known)
        if s.other == "open":
            if s.height >= other_until:
                move("C", "takes back the other coin", other="C", at_once=True)
            can_claim = s.known or maker == "R"
            if can_claim and honest == "R" and not s.known:
                can_claim = s.height <= other_until - 3
            if can_claim:
                move("R", "claims the other coin", other="R", known=True, at_once=s.known)
        if s.height < LAST and not urgent:
            mined = s.claiming and s.ours == "open"
            ours = "C" if mined else s.ours
            nxt = s._replace(height=s.height + 1, ours=ours, claiming=False)
            moves.append((f"height {s.height + 1}: next block", nxt))
        for text, nxt in moves:
            if nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, [*log, text]))
    return None


if __name__ == "__main__":
    for rule in (FIRST_DRAFT, JOINT_RULE):
        for honest in "CR":
            for maker in "CR":
                loss = find_loss(honest, maker, rule)
                print(f"{rule.name}: honest {honest}, secret made by {maker}: "
                      + ("no loss" if loss is None else "LOSS"))
                for line in loss or ():
                    print("   ", line)
