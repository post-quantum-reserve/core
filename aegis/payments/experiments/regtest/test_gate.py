"""Offline controls for the two payment decisions and the recorded adapter."""
from copy import deepcopy
from pathlib import Path
import json
import unittest
from embit.transaction import Transaction
from embit.script import Script
from adapter import check
from wire import decode, receive
from verify import BASE, ORDER, descriptors, low_s, pre_sign, post_sign


def load(name):
    return json.loads(Path(__file__).with_name(name).read_text())


def flip(data, idx):
    b = bytearray(data)
    b[idx] ^= 1
    return bytes(b)


class Gate(unittest.TestCase):
    def setUp(self):
        self.select('fixture.json')

    def select(self, name):
        self.r = load(name)
        self.intent = self.r['instruction']
        self.desc = self.r['descriptor']
        self.signed = bytes.fromhex(self.r['signed'])
        self.approved = bytes.fromhex(self.r['approved'])
        funding = bytes.fromhex(self.r['funding'])
        self.prev = {Transaction.parse(funding).hash(): funding}

    def assess(self, **changes):
        args = dict(instruction=self.intent, descriptor=self.desc,
                    previous=self.prev, unsigned=self.approved)
        return pre_sign(**{**args, **changes})

    def deny(self, reason, **changes):
        result = self.assess(**changes)
        self.assertEqual((result.status, result.reason, result.approved),
                         ('reject', reason, None))

    def mutable(self):
        return Transaction.parse(self.approved)

    def test_equality_and_order(self):
        for name in ['one.json', 'fixture.json', 'three.json']:
            self.select(name)
            d = self.assess()
            self.assertEqual((d.status, d.fee, d.debit, d.approved),
                             ('match', 1000, 51000, self.approved))
            tx = post_sign(d.approved, self.prev, self.signed)
            self.assertEqual(tx.txid().hex(), self.r['txid'])
            other = self.mutable()
            other.vout.reverse()
            self.assertEqual(self.assess(unsigned=other.serialize()).approved, other.serialize())
            with self.assertRaisesRegex(ValueError, 'approval mismatch'):
                post_sign(other.serialize(), self.prev, self.signed)

    def test_missing(self):
        for kwargs in [dict(instruction=None),dict(descriptor=None),dict(previous={}),
                       dict(instruction={k:v for k,v in self.intent.items() if k != 'fee_cap'})]:
            d = self.assess(**kwargs)
            self.assertEqual((d.status,d.approved), ('hold',None))

    def test_policy(self):
        for field, value, reason in [
            ('network','unknown','network'), ('amount',50001,'recipient or amount'),
            ('recipient_script','0014'+'ab'*20,'recipient or amount'),
            ('recipient_script','01','recipient script'), ('change_index',7,'change ownership'),
            ('fee_cap',999,'fee cap'), ('debit_cap',50999,'debit cap'),
            ('amount',True,'amount'), ('fee_cap',-1,'fee_cap'),
            ('debit_cap',2**64,'debit_cap'), ('change_index',2**31,'account path')]:
            with self.subTest(field=field):
                self.deny(reason, instruction={**self.intent,field:value})
        # Valid alternative instructions and proposals must not depend on fixture amounts.
        tx = self.mutable()
        tx.vout[1].value -= 51
        tx.vout[0].value += 50
        d = self.assess(unsigned=tx.serialize(),
                        instruction={**self.intent,'amount':49949,'fee_cap':1001})
        self.assertEqual((d.status,d.fee,d.debit), ('match',1001,50950))

    def test_descriptor(self):
        self.deny('account descriptor',descriptor=self.desc[::-1])
        self.deny('account descriptor',descriptor=[self.desc[0][:-1], self.desc[1]])
        self.deny('account encoding',instruction={**self.intent,'account':'invalid'},
                  descriptor=descriptors('invalid'))
        other = load('one.json')
        self.deny('change ownership', instruction={**self.intent,'account':other['account']},
                  descriptor=other['descriptor'])
        with self.assertRaisesRegex(ValueError,'metadata'):
            check({**self.r,'account':'invalid'})

    def test_paths(self):
        self.select('three.json')
        self.assertEqual([v['path'][3:] for v in self.intent['inputs']],[[0,7],[1,0],[0,3]])
        for i, suffix, reason in [(0,[0,0],'input ownership'),(1,[0,1],'input ownership'),
                                   (2,[0,2],'input ownership'),(0,[2,7],'account path'),
                                   (1,[1,1],'reused input as change')]:
            intent = deepcopy(self.intent)
            intent['inputs'][i]['path'] = BASE+suffix
            self.deny(reason, instruction=intent)
        for field, v in [('vout',0),('txid','00'*32)]:
            intent = deepcopy(self.intent)
            intent['inputs'][0][field] = v
            self.deny('outpoint', instruction=intent)

    def test_unsigned(self):
        for field, value, reason in [('version',1,'version'),('locktime',1,'locktime')]:
            tx = self.mutable()
            setattr(tx, field, value)
            self.deny(reason, unsigned=tx.serialize())
        for i in range(2):
            tx = self.mutable()
            tx.vin[i].sequence -= 1
            self.deny('sequence', unsigned=tx.serialize())
            tx = self.mutable()
            tx.vout[i].script_pubkey = Script(flip(tx.vout[i].script_pubkey.data,-1))
            self.deny(['change ownership','recipient or amount'][i],unsigned=tx.serialize())
        tx = self.mutable()
        tx.vin[1] = tx.vin[0]
        self.deny('duplicate input', unsigned=tx.serialize())
        tx = self.mutable()
        tx.vin[0].script_sig = Script(bytes([1]))
        self.deny('scriptSig', unsigned=tx.serialize())
        tx = self.mutable()
        tx.vout[0].value += 1001
        self.deny('fee cap', unsigned=tx.serialize())
        tx.vout[0].value = 0
        self.deny('output amount', unsigned=tx.serialize())
        tx.vout.pop()
        self.deny('shape', unsigned=tx.serialize())
        self.deny('witness in proposal', unsigned=self.signed)
        self.deny('malformed transaction',unsigned=self.approved+b'x')

    def test_proposal_evidence(self):
        tx = self.mutable()
        tx.vout[1].script_pubkey = Script(flip(tx.vout[1].script_pubkey.data,-1))
        self.deny('recipient or amount', unsigned=tx.serialize(), previous={})
        self.assertEqual(self.assess(instruction=None, unsigned=tx.serialize()).status, 'hold')
        self.deny('transaction size', unsigned=b'')
        self.deny('transaction size', unsigned=bytearray(self.approved))
        self.deny('account path', instruction={**self.intent, 'change_index':True})
        self.deny('recipient script', instruction={**self.intent,
                  'recipient_script':tx.vout[0].script_pubkey.data.hex()})
        with self.assertRaisesRegex(ValueError, 'approval mismatch'):
            post_sign(self.approved, self.prev, flip(self.signed,-1))

    def test_adapter_paths(self):
        self.select('three.json')
        # Substitute a different internal child in a host acknowledgement only.
        from wire import path
        old = path(1,BASE+[1,0])
        new = path(1,BASE+[1,1])
        for pair in self.r['packets']:
            if pair[0] == 'host' and old.hex() in pair[1]:
                pair[1] = pair[1].replace(old.hex(),new.hex())
                with self.assertRaisesRegex(ValueError,'acknowledgement mismatch'):
                    check(self.r)
                return
        self.fail('missing prior-change acknowledgement')

    def test_mismatches(self):
        self.select('three.json')
        tx = Transaction.parse(self.signed)
        for field in [item.serialize() for item in (*tx.vin,*tx.vout)]:
            with self.assertRaisesRegex(ValueError,'approval mismatch'):
                post_sign(self.approved,self.prev,self.signed.replace(field,flip(field,0)))
        for i,w in enumerate(tx.vin):
            sig,key = w.witness.items
            for data,idx,reason in [(sig,-1,'signature scope'),(key,-1,'funding script'),
                                    (sig,-2,f'invalid signature {i}')]:
                with self.subTest(i=i,reason=reason), self.assertRaisesRegex(ValueError,reason):
                    post_sign(self.approved,self.prev,self.signed.replace(data,flip(data,idx)))
        with self.assertRaisesRegex(ValueError, 'witness count'):
            post_sign(self.approved,self.prev,self.approved)

    def test_high_s_rejected(self):
        # BIP 146: (r, ORDER - s) is strict DER and ECDSA-valid but not low S.
        self.select('three.json')
        tx = Transaction.parse(self.signed)
        for i, w in enumerate(tx.vin):
            sig, key = w.witness.items
            der = sig[:-1]
            self.assertTrue(low_s(der))
            rlen = der[3]
            r = der[4:4 + rlen]
            s = int.from_bytes(der[6 + rlen:], 'big')
            hs = (ORDER - s).to_bytes(33, 'big').lstrip(b'\0')
            if hs[0] & 0x80:
                hs = b'\0' + hs
            body = b'\x02' + bytes([len(r)]) + r + b'\x02' + bytes([len(hs)]) + hs
            high = b'\x30' + bytes([len(body)]) + body + sig[-1:]
            self.assertFalse(low_s(high[:-1]))
            w.witness.items[0] = high
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, f'invalid signature {i}'):
                post_sign(self.approved, self.prev, tx.serialize())
            w.witness.items[0] = sig

    def test_output_sum_cap(self):
        tx = self.mutable()
        tx.vout[0].value = tx.vout[1].value = 2 * 10**15
        self.assertEqual(pre_sign(self.intent, self.desc, self.prev, tx.serialize()).reason,
                         'output amount')

    def test_previous(self):
        (h,raw), = self.prev.items()
        changed = {h:flip(raw,-1)}
        self.deny('previous transaction hash', previous=changed)
        with self.assertRaisesRegex(ValueError,'previous transaction hash'):
            post_sign(self.approved,changed,self.signed)
        with self.assertRaisesRegex(ValueError,'missing funding'):
            post_sign(self.approved,{},self.signed)

    def test_altered_reply(self):
        for pair in self.r['packets']:
            raw = bytes.fromhex(pair[1])
            if pair[0] == 'host' and raw[:5] == b'?##\x00\x16':
                pair[1] = flip(raw, 12).hex()
                with self.assertRaisesRegex(ValueError, 'acknowledgement mismatch'):
                    check(self.r)
                return
        self.fail('fixture has no TxAck')

    def test_wire_bounds(self):
        for raw in ('088000', '08010802', '0a02ff', '00ff', '808080801000'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode(bytes.fromhex(raw))
        for raw in (bytes(64), b'?##'+bytes(2)+(4097).to_bytes(4,'big')+bytes(55)):
            with self.assertRaises(ValueError):
                receive(lambda: raw)

    def test_definite_violation_before_missing_evidence(self):
        self.deny('account descriptor', descriptor=[])
        self.deny('malformed transaction', instruction=None, unsigned=b'corrupt')
        no_cap = {k: v for k, v in self.intent.items() if k != 'fee_cap'}
        tx = self.mutable()
        tx.vin[0].sequence = 0
        self.deny('sequence', instruction=no_cap, unsigned=tx.serialize())
        tx = self.mutable()
        tx.vin[0].script_sig = Script(bytes([1]))
        self.deny('scriptSig', instruction=None, unsigned=tx.serialize())
        script = self.intent['recipient_script']
        for text in (script.upper(), script[:4] + ' ' + script[4:]):
            self.deny('recipient script', instruction={**self.intent, 'recipient_script': text})

    def test_host_packets_must_match_framing(self):
        for i, pair in enumerate(self.r['packets']):
            if pair[0] == 'host':
                pair[1] = flip(bytes.fromhex(pair[1]), -1).hex()
                with self.assertRaisesRegex(ValueError, 'host packet bytes'):
                    check(self.r)
                return
        self.fail('fixture has no host packet')

    def test_sign_refuses_several_funding_transactions(self):
        from adapter import sign
        from verify import parse
        tx = self.mutable()
        other = parse(bytes.fromhex(load('one.json')['funding']))
        tx.vin[1].txid = other.hash()[::-1]
        tx.vin[1].vout = 0
        raw = tx.serialize()

        def forbidden_call(*_args):
            raise AssertionError('device must not be contacted')

        # pre_sign can match inputs from several parents; stand in for such a
        # match so that only the adapter's own guard is exercised.
        from unittest import mock
        from policy import Decision
        matched = Decision('match', 'stand-in', raw, 1000, 51000)
        with mock.patch('adapter.pre_sign', return_value=matched), \
                self.assertRaisesRegex(ValueError, 'one funding transaction'):
            sign(forbidden_call, self.intent, self.desc, self.prev, raw)

    def test_incomplete(self):
        self.r['packets'].pop()
        with self.assertRaises(ValueError):
            check(self.r)

    def test_sign_requires_matching_decision(self):
        from adapter import sign

        called = False

        def forbidden_call(*_args):
            nonlocal called
            called = True
            raise AssertionError('call must not run when pre_sign gate refuses')

        (h, raw_prev), = self.prev.items()
        for kwargs in [
            dict(instruction=None),
            dict(descriptor=None),
            dict(previous={}),
            dict(instruction={**self.intent, 'fee_cap': 999}),
            dict(instruction={**self.intent, 'change_index': 2}),
            dict(candidate=flip(self.approved, -1)),
            dict(candidate=self.signed),
            dict(previous={h: flip(raw_prev, -1)}),
        ]:
            args = dict(instruction=self.intent, descriptor=self.desc,
                        previous=self.prev, candidate=self.approved)
            args.update(kwargs)
            with self.assertRaises(ValueError):
                sign(forbidden_call, **args)
        self.assertFalse(called)

        seen = []

        def stop_after_header(kind, body, _rec):
            seen.append((kind, body))
            return 0, b''

        with self.assertRaisesRegex(ValueError, 'expected request'):
            sign(stop_after_header, self.intent, self.desc, self.prev, self.approved)
        self.assertEqual([k for k, _ in seen], [15])


if __name__ == '__main__':
    unittest.main()
