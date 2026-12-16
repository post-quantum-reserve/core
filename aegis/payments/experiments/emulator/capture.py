"""Run only a fresh pinned emulator. No device selection or broadcast interface."""
from pathlib import Path
import hashlib, json, os, struct, tempfile, io
from trezorlib._internal.emulator import CoreEmulator
from trezorlib import debuglink, btc, messages as m, protobuf
from mnemonic import Mnemonic
from bech32 import encode, decode

PIN = 'abe661791ad467b534c645e2d0508ee0b83c22012ce286cfdfb3005b8113e27a'
BASE = [0x80000054, 0x80000001, 0x80000000]
FINAL = 0xffffffff
def sha(b):
    return hashlib.sha256(b).digest()


def script(hrp, address):
    v, data = decode(hrp, address)
    assert v == 0 and len(data) == 20
    return b'\x00\x14' + bytes(data)


def payload(txid, idx, outs):
    return (struct.pack('<IB32sIBIB', 2, 1, txid, idx, 0, FINAL, len(outs)) +
            b''.join(struct.pack('<QB', n, len(s)) + s for n,s in outs) + bytes(4))


def frames(chunks):
    result = []
    remaining = 0
    for direction, data in chunks:
        assert len(data) == 64 and data[0] == 63
        if not remaining:
            assert data[1:3] == b'##'
            kind, remaining = struct.unpack('>HI', data[3:9])
            buf = b''
            sender = direction
            data = data[9:]
        else:
            assert direction == sender
            data = data[1:]
        buf += data[:remaining]
        remaining = max(0, remaining - len(data))
        if not remaining and kind in (15,21,22):
            assert (sender == 'device') == (kind == 21)
            result.append([kind, buf.hex()])
    assert remaining == 0
    return result


def trial(client, session, coin, hrp, mode):
    addr = encode(hrp, 0, bytes(range(1,21)))
    def derive(path):
        return script(hrp, btc.get_address(session, coin, path,
                      script_type=m.InputScriptType.SPENDWITNESS))
    fund = BASE + [0,0]
    change = BASE + [1,7 if mode == 2 else 0]
    n = 51000 if mode == 0 else 200000
    funding = [(n, derive(fund))]
    if mode == 2:
        funding.insert(0, (12000, script(hrp, addr)))
    idx = len(funding)-1
    ancestor = bytes(range(32))
    old = payload(ancestor, 0, funding)
    txid = sha(sha(old))[::-1]
    prev = m.TransactionType(version=2, lock_time=0, inputs=[m.TxInputType(
        prev_hash=ancestor[::-1], prev_index=0, script_sig=b'', sequence=FINAL)],
        bin_outputs=[m.TxOutputBinType(amount=v,script_pubkey=s) for v,s in funding])
    inp = m.TxInputType(address_n=fund,prev_hash=txid,prev_index=idx,
                        amount=n,sequence=FINAL,script_type=m.InputScriptType.SPENDWITNESS)
    out = [m.TxOutputType(amount=50000, address=addr)]
    fields = [(50000, script(hrp,addr))]
    if mode:
        out.append(m.TxOutputType(amount=149000,address_n=change,
                                  script_type=m.OutputScriptType.PAYTOWITNESS))
        fields.append((149000,derive(change)))
    if mode == 2:
        out.reverse()
        fields.reverse()
    unsigned = payload(txid[::-1],idx,fields)
    tr = client.transport
    write,read = tr.write_chunk,tr.read_chunk
    chunks = []
    def record(data, **kw):
        chunks.append(('host',bytes(data)))
        return write(data,**kw)
    def receive(*args, **kw):
        data = read(*args, **kw)
        chunks.append(('device',bytes(data)))
        return data
    tr.write_chunk, tr.read_chunk = record, receive
    try:
        _, signed = btc.sign_tx(session, coin, [inp], out, prev_txes={txid:prev},version=2)
    finally:
        tr.write_chunk, tr.read_chunk = write,read
    stream = frames(chunks)
    assert stream[0][0] == 15 and stream[-1][0] == 21
    return dict(coin=coin,case=mode,previous=old.hex(),unsigned=unsigned.hex(),
                signed=signed.hex(),frames=stream)


def main():
    if any(Path(f"{coin}-{i}.json").exists() for coin in ("Regtest", "Testnet") for i in range(3)):
        raise RuntimeError("Use an empty directory for fresh captures")
    exe=Path('T2.10.0').resolve()
    assert sha(exe.read_bytes()).hex()==PIN
    with tempfile.TemporaryDirectory() as root:
        wrapper=Path(root)/'emulator'
        wrapper.write_text('#!/bin/sh\nexec /lib64/ld-linux-x86-64.so.2 "$EMU" "$@"\n')
        wrapper.chmod(0o700)
        os.environ['EMU']=str(exe)
        em=CoreEmulator(wrapper,root,headless=True,port=23941,logfile=os.devnull)
        try:
            em.start()
            c=em.client
            f=c.features
            assert (f.major_version,f.minor_version,f.patch_version)==(2,10,0) and not f.initialized
            debuglink.load_device(c.get_seedless_session(), Mnemonic('english').generate(128),
                                  None,False,'Disposable synthetic fixture')
            session=c.get_session()
            for network,hrp in [('Regtest','bcrt'),('Testnet','tb')]:
                for mode in range(3):
                    result=trial(c,session,network,hrp,mode)
                    Path(f'{network}-{mode}.json').write_text(json.dumps(result,indent=2)+'\n')
                    print(network,mode,len(result['frames']),flush=True)
        finally:
            em.stop()

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Keep assertions enabled')
    main()
