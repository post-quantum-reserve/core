"""Read only the six public synthetic examples. Never connect to a wallet."""
from pathlib import Path
import hashlib, io, json
from trezorlib import messages as m, protobuf
from bitcoin.core import CTransaction, Hash160
from bitcoin.core.script import CScript, SignatureHash, SIGVERSION_WITNESS_V0, SIGHASH_ALL
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

if not __debug__:
    raise RuntimeError("Keep assertions enabled")


def load(cls, raw):
    return protobuf.load_message(io.BytesIO(raw), cls)


def verify(case):
    records = [(k, bytes.fromhex(s)) for k,s in case["frames"]]
    assert [k for k,_ in records] == [15] + [21,22]*((len(records)-2)//2) + [21]
    prev = CTransaction.deserialize(bytes.fromhex(case["previous"]))
    proposal = bytes.fromhex(case["unsigned"])
    signed = bytes.fromhex(case["signed"])
    tx = CTransaction.deserialize(signed)
    assert tx.serialize() == signed and tx.serialize(dict(include_witness=False)) == proposal
    inp, = tx.vin
    assert inp.prevout.hash == prev.GetTxid() and not inp.scriptSig
    funding = prev.vout[inp.prevout.n]
    assert funding.nValue - sum(o.nValue for o in tx.vout) == 1000
    assert tx.nVersion == 2 and tx.nLockTime == 0 and inp.nSequence == 0xffffffff
    pay = tx.vout[int(case['case'] == 2)]
    assert pay.nValue == 50000 and pay.scriptPubKey == b'\x00\x14'+bytes(range(1,21))
    hdr = load(m.SignTx,records[0][1])
    assert (hdr.coin_name,hdr.inputs_count,hdr.outputs_count,hdr.version,hdr.lock_time) == (
        case["coin"],1,len(tx.vout),2,0)
    requests = [load(m.TxRequest, raw) for k,raw in records if k == 21]
    chunks, sigs = [], []
    for i,r in enumerate(requests):
        assert (r.request_type == m.RequestType.TXFINISHED) == (i == len(requests)-1)
        if r.details and r.details.tx_hash is not None:
            assert r.details.tx_hash == prev.GetTxid()[::-1]
        if r.serialized:
            chunks.append(r.serialized.serialized_tx or b'')
            if r.serialized.signature is not None:
                assert r.serialized.signature_index == 0
                sigs.append((i, r.serialized.signature))
    assert b''.join(chunks) == signed
    (when, der), = sigs
    sig, pub = tx.wit.vtxinwit[0].scriptWitness.stack
    assert sig == der + bytes([SIGHASH_ALL])
    assert funding.scriptPubKey == b'\x00\x14'+Hash160(pub)
    code = CScript(bytes.fromhex("76a914")+Hash160(pub)+bytes.fromhex("88ac"))
    pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(),pub)
    def check(amount):
        digest = SignatureHash(code,tx,0,SIGHASH_ALL,amount=amount,sigversion=SIGVERSION_WITNESS_V0)
        pk.verify(der,digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    check(funding.nValue)
    try:
        check(funding.nValue+1)
    except InvalidSignature:
        pass
    else:
        raise AssertionError('Wrong previous amount passed')
    first, last = records[1][1], records[-1][1]
    # #229 expects an exact, unextended current input request and bare finish.
    assert first != bytes.fromhex("080012020800") and last != bytes.fromhex("0803")
    return [len(requests), [len(x) for x in chunks if x], when+1, len(signed), first.hex()]


if __name__ == '__main__':
    for network in ['Regtest','Testnet']:
        for i in range(3):
            file = Path(__file__).with_name(f'{network}-{i}.json')
            print(file.name,verify(json.loads(file.read_text())))
