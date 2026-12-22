"""Regtest fixture profile. Build an immutable request/response dictionary from facts.

Regtest harness tooling only: see PROVENANCE.md for where this code came from
and the maintainer's Constitution §3.1 determination. Product code must not
import or copy it.
"""
import json
from pathlib import Path
from embit.hashes import double_sha256
from embit.networks import NETWORKS
from verify import BASE, NETWORK, parse, pre_sign, post_sign, require
from wire import build_tx_table, decode, packets, receive


def table(unsigned, funding, intent):
    tx, prev = parse(unsigned), parse(funding)
    return build_tx_table(
        tx,
        prev,
        intent,
        BASE,
        NETWORK,
        lambda spk: spk.address(NETWORKS[NETWORK]),
    )


class Exchange:
    def __init__(self, approved, funding, intent):
        self.header,self.rows = table(approved,funding,intent)
        self.count = len(intent['inputs'])
        self.covered = set()
        self.signatures = {}
        self.chunks = bytearray()
        self.requests = 0
        self.done = False

    def answer(self, body):
        self.requests += 1
        require(not self.done and self.requests <= 64, 'unexpected request')
        msg = decode(body)
        require(set(msg) == {1,2,3},'request fields')
        result = decode(msg[3])
        require(set(result) in ({3},{1,2,3}) and isinstance(result[3],bytes),'result fields')
        require(1 not in result or isinstance(result[2],bytes),'result fields')
        self.chunks.extend(result[3])
        if 1 in result:
            i = result[1]
            require(i in range(self.count) and i not in self.signatures,'signature index')
            self.signatures[i] = (self.requests,result[2])
        if msg[1] == 3:
            require(msg[2] == b'' and self.covered == self.rows.keys()
                    and len(self.signatures) == self.count,'incomplete finish')
            self.done = True
            return None
        key = msg[1],msg[2]
        require(key in self.rows, 'unsupported request')
        self.covered.add(key)
        return self.rows[key]


def sign(call, instruction, descriptor, previous, candidate):
    decision = pre_sign(instruction, descriptor, previous, candidate)
    approved = decision.before_sign(candidate)
    tx = parse(approved)
    # The recorded profile covers one funding transaction. pre_sign accepts
    # inputs from several parents, so refuse those before contacting the device.
    require(len({v.txid for v in tx.vin}) == 1, 'one funding transaction')
    funding = previous[tx.vin[0].txid[::-1]]
    x = Exchange(approved,funding,instruction)
    recording = []
    kind, data = 15,x.header
    while not x.done:
        tag,body = call(kind,data,recording)
        require(tag == 21,'expected request')
        kind,data = 22,x.answer(body)
    return bytes(x.chunks),recording


def check(record):
    signed = bytes.fromhex(record['signed'])
    prev = bytes.fromhex(record['funding'])
    approved = bytes.fromhex(record['approved'])
    intent = record['instruction']
    require(record['account'] == intent['account'] and
            record['change_index'] == intent['change_index'], 'fixture metadata')
    previous = {parse(prev).hash(): prev}
    result = pre_sign(intent, record['descriptor'], previous, approved)
    tx = post_sign(result.before_sign(approved), previous, signed)
    x = Exchange(approved,prev,intent)
    chunks = iter(record['packets'])

    def read(sender):
        raw = []
        def packet():
            pair = next(chunks,None)
            require(pair is not None and pair[0] == sender, 'truncated or reversed packet')
            raw.append(bytes.fromhex(pair[1]))
            return raw[-1]
        message = receive(packet)
        # receive() drops bytes after the declared size. Host packets must match
        # the framing exactly, padding included. Device packets may carry stale
        # bytes after the payload, so only their payload is compared.
        require(sender != 'host' or raw == packets(*message), 'host packet bytes')
        return message

    require(read('host') == (15,x.header),'header')
    while not x.done:
        kind,body = read('device')
        if kind == 26:
            require(read('host') == (27,b''), 'button acknowledgement')
            continue
        require(kind == 21,'unexpected message')
        reply = x.answer(body)
        if reply is not None:
            require(read('host') == (22,reply),'acknowledgement mismatch')
    require(next(chunks,None) is None and bytes(x.chunks) == signed,'wire result')
    for i,(_,sig) in x.signatures.items():
        require(sig == tx.vin[i].witness.items[0][:-1],'wire signature')
    print('inputs',len(tx.vin),'requests',x.requests,'signature positions',
          {i:j for i,(j,_) in x.signatures.items()},'txid',tx.txid().hex())
    return tx


def replay(path):
    r = json.loads(path.read_text())
    tx = check(r)
    require(tx.txid().hex() == r['txid'], 'txid')
    require(double_sha256(tx.serialize())[::-1].hex() == r['wtxid'], 'wtxid')
    proof = bytes.fromhex(r['proof'])
    require(len(proof) == 151 and proof[80:85] == bytes([2,0,0,0,2]) and
            proof[149:] == bytes([1,5]), 'expected two-leaf regtest proof')
    require(proof[117:149] == tx.hash() and double_sha256(proof[85:149]) == proof[36:68]
            and double_sha256(proof[:80])[::-1].hex() == r['block'], 'block inclusion')


if __name__ == '__main__':
    for filename in ('one.json', 'fixture.json', 'three.json'):
        replay(Path(__file__).with_name(filename))
