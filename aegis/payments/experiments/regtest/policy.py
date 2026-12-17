"""Pure policy functions exercised by the repository's dependency-free CI job."""
from dataclasses import dataclass

MAX_MONEY = 21_000_000 * 10**8


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    approved: bytes | None = None
    fee: int | None = None
    debit: int | None = None

    def __post_init__(self):
        require(self.status in ('match', 'hold', 'reject'), 'decision')
        if self.status == 'match':
            require(type(self.approved) is bytes and self.approved, 'missing approved bytes')
            require(type(self.fee) is int and self.fee >= 0 and
                    type(self.debit) is int and self.debit > 0, 'missing matched amounts')
        else:
            require(self.approved is None, 'approval on refusal')
            require(self.fee is None and self.debit is None, 'amounts on refusal')

    def before_sign(self, candidate):
        require(self.status == 'match', self.reason)
        require(self.approved == candidate, 'proposal changed after approval')
        return self.approved


def check_outputs(intent, outputs, pay, change):
    """The caller must supply the independently derived change script."""
    amount = intent['amount']
    require(type(amount) is int and 0 < amount <= MAX_MONEY, 'amount')
    require(len(outputs) == 2, 'shape')
    require(pay != change, 'recipient script')
    require(all(type(n) is int and 0 < n <= MAX_MONEY for _, n in outputs), 'output amount')
    paid = [n for script,n in outputs if script == pay]
    back = [n for script,n in outputs if script == change]
    require(paid == [intent['amount']], 'recipient or amount')
    require(len(back) == 1, 'change ownership')
    return back[0]


def check_totals(intent, total, retained):
    for field in ('amount', 'fee_cap', 'debit_cap'):
        value = intent[field]
        require(type(value) is int and 0 <= value <= MAX_MONEY, field)
    require(type(total) is int and 0 < total <= MAX_MONEY, 'input total')
    require(type(retained) is int, 'change amount')
    debit = total - retained
    fee = debit - intent['amount']
    require(0 <= fee <= intent['fee_cap'], 'fee cap')
    require(0 < debit <= intent['debit_cap'], 'debit cap')
    return fee, debit
