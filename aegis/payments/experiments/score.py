"""Summarize public trial rows or a revealed study. No authorization or pass verdict."""
import csv
from collections import Counter, defaultdict
from pathlib import Path
import sys

ARMS = ('suite', 'suite-record', 'sparrow', 'sparrow-record', 'aegis')


def score(rows):
    groups = defaultdict(dict)
    totals = defaultdict(Counter)
    for r in rows:
        key = r['operator'], r['pair']
        arm, expected, observed = r['arm'], r['expected'], r['observed']
        if not all(key) or arm not in ARMS or arm in groups[key]:
            raise ValueError('missing identity, duplicate or unknown arm')
        if expected not in ('match','hold','reject') or observed not in (
                'match','hold','reject','unsupported'):
            raise ValueError('unrecognized decision')
        if any(x['expected'] != expected for x in groups[key].values()):
            raise ValueError('unmatched labels')
        groups[key][arm] = r
        c = totals[key[0],arm]
        c['total'] += 1
        c['supported'] += observed != 'unsupported'
        c['valid'] += expected == 'match'
        c['valid_matches'] += observed == expected == 'match'
        c['unsafe'] += observed == 'match' and expected != 'match'
        c['unnecessary_stops'] += observed != 'match' and expected == 'match'
        c['decision_errors'] += observed != expected
        c['amount_errors'] += (r['fee'],r['debit']) != (r['expected_fee'],r['expected_debit'])
        for f in ('seconds','omissions','interventions','disclosures'):
            v = int(r[f])
            if v < 0:
                raise ValueError(f)
            c[f] += v
    if not groups or any(set(group) != set(ARMS) for group in groups.values()):
        raise ValueError('empty or incomplete comparison')
    return totals


def self_test():
    rows = [dict(operator='demo',pair='1',arm=a,expected='reject',observed='reject',
                 fee='1000',debit='?',expected_fee='1000',expected_debit='?',
                 seconds='3',omissions='0',interventions='0',disclosures='0') for a in ARMS]
    rows[-1]['observed'] = 'match'
    rows[1]['observed'] = 'unsupported'
    rows[2]['fee'] = '?'
    t = score(rows)
    if (t['demo','aegis']['unsafe'],t['demo','suite-record']['supported'],
        t['demo','sparrow']['amount_errors']) != (1,0,1):
        raise RuntimeError('counter check failed')
    for bad in [[], rows[:-1], rows+rows[:1]]:
        try:
            score(bad)
        except ValueError:
            continue
        raise RuntimeError('invalid grouping accepted')
    print('Scorer self-test passed. No operator observations.')


if __name__ == '__main__':
    if len(sys.argv) == 1:
        self_test()
    else:
        with Path(sys.argv[1]).open(newline='') as f:
            totals = score(csv.DictReader(f))
        for key, counts in sorted(totals.items()):
            print(*key, dict(counts))
        if len(totals) < 2*len(ARMS) or min(c['total'] for c in totals.values()) < 24:
            print('Insufficient matched decisions')
