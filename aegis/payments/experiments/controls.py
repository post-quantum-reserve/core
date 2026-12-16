"""Paper decision model on public synthetic cases. Never an authorization API."""
import json
from pathlib import Path
from collections import Counter
from bitcoin.core import CTransaction

if not __debug__:
    raise RuntimeError("Keep assertions enabled")
PAY = bytes([0,20])+bytes(range(1,21))
ROOT = Path(__file__).parent / 'emulator'


def classify(outs, point, allowed, funds, change, intent=True, conflict=False,
             fee_cap=1000, debit_cap=51000):
    # Only one input and one designated payee. Ownership is an external fact.
    if conflict or not 1 <= len(outs) <= 2 or any(n < 0 for _,n in outs):
        return 'reject', None, None
    total = sum(n for _,n in outs)
    fee = None if funds is None else funds-total
    bad = fee is not None and fee < 0
    if intent:
        pay = [n for script,n in outs if script == PAY]
        bad |= point != allowed or pay != [50000]
        bad |= fee is not None and fee > fee_cap
    # Ownership comes from the supplied change evidence, even with a bad payee.
    owned = [n for script,n in outs if change is not None and script == change]
    retained = None
    if owned:
        retained = sum(owned)
        bad |= len(owned) != 1
    elif len(outs) == 1 and (not intent or outs[0][0] == PAY):
        retained = 0
    elif intent and change is not None:
        bad = True
    debit = None if funds is None or retained is None else funds-retained
    if debit is not None and (debit < 0 or (intent and debit > debit_cap)):
        bad = True
    verdict = 'reject' if bad else 'hold' if not intent or debit is None else 'match'
    return verdict, fee, debit


def run():
    counts = Counter()
    for network in ('Regtest','Testnet'):
        for i in range(3):
            case = json.loads((ROOT / f'{network}-{i}.json').read_text())
            tx = CTransaction.deserialize(bytes.fromhex(case['unsigned']))
            prev = CTransaction.deserialize(bytes.fromhex(case['previous']))
            vin, = tx.vin
            point = vin.prevout.hash, vin.prevout.n
            allowed = prev.GetTxid(), int(i == 2)
            assert point == allowed
            funds = prev.vout[allowed[1]].nValue
            outs = [(bytes(o.scriptPubKey),o.nValue) for o in tx.vout]
            # Stipulate the original change as known for this control only.
            change = outs[int(i == 1)][0] if i else None
            def check(label, expected, **delta):
                args = dict(outs=outs, point=point, allowed=allowed, funds=funds, change=change)
                result = classify(**{**args, **delta})
                assert result == expected, (network,i,label,result,expected)
                counts[result[0]] += 1
                print(network, i, label, *result)
            ok = 'match',1000,51000
            no = 'reject',1000,51000
            check('equal',ok)
            check('missing-record',('hold',1000,51000),intent=False)
            check('missing-funding',('hold',None,None),funds=None)
            check('conflict',('reject',None,None),conflict=True)
            check('fee-cap',no,fee_cap=999)
            check('debit-cap',no,debit_cap=50999)
            check('outpoint',('reject',None,None),point=(point[0],point[1]+1),funds=None)
            altered = [(s,n+int(s == PAY)) for s,n in outs]
            check('one-more',('reject',999,51000),outs=altered)
            check('wrong-amount-gap',('reject',None,None),outs=altered,funds=None)
            wrong = [(PAY[:-1]+b'\xff' if s == PAY else s,n) for s,n in outs]
            check('recipient',('reject',1000,None),outs=wrong,change=None)
            if i:
                check('reverse',ok,outs=outs[::-1])
                check('unknown-change',('hold',1000,None),change=None)
                changed = [(s,n-int(s != PAY)) for s,n in outs]
                check('excess',('reject',1001,51001),outs=changed)
                check('fee-gap',('reject',1001,None),outs=changed,change=None)
    # Regression checks outside the original 76-case count.
    owned = b'known change'
    swapped = [(b'different recipient',50000),(owned,149000)]
    assert classify(swapped,1,1,200000,owned) == ('reject',1000,51000)
    assert classify(swapped,1,2,200000,owned,intent=False,
                    fee_cap=0,debit_cap=0) == ('hold',1000,51000)
    assert classify(swapped,1,2,198999,owned,intent=False) == ('reject',-1,49999)
    print(counts)


if __name__ == '__main__':
    run()
