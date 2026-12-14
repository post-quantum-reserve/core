"""Display experiment for one invoice. The caller supplies a reconciled local snapshot."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Observation:
    checked: bool = False
    fresh: bool = True
    node_seen: bool = False
    conflict: bool = False
    evicted: bool = False
    reorg: bool = False
    confirmations: int = 0

    def display(self):
        if self.confirmations < 0:
            raise ValueError("negative confirmation count")
        if self.conflict:
            return "conflict"
        if self.reorg or not self.fresh or (self.confirmations and self.evicted):
            return "rechecking"
        if not self.checked:
            return "checking"
        if self.confirmations:
            return f"included ({self.confirmations})"
        if self.evicted:
            return "no longer observed"
        return "pending"
