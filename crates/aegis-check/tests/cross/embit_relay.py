"""Independent check of the Relay PSBTs with embit 0.8.0 (MIT), an unrelated
PSBT implementation. Not run in CI (embit is not a CI dependency).

    AEGIS_RELAY_DUMP=/tmp/relay.txt cargo test -p aegis-check --test relay_summary rebuild_writes
    python3 -I crates/aegis-check/tests/cross/embit_relay.py /tmp/relay.txt

For each rebuilt PSBT: embit parses it, its own verify() accepts it (each
NON_WITNESS_UTXO hashes to its input's previous txid), and a signer holding the
BIP 39 "abandon ... about" seed signs every input from the PSBT's derivation
data alone. The finalized transaction keeps the PSBT's unsigned transaction,
and every signature verifies (BIP 143 or BIP 341 sighash, computed by embit)
against the funding output the PSBT carries.
"""
import glob
import os
import sys

import embit
from embit import bip32, bip39, ec
from embit.finalizer import finalize_psbt
from embit.psbt import PSBT
from embit.script import p2pkh_from_p2wpkh

# Recorded with embit 0.8.0: refuse any other installed version. (Read from
# the installed distribution's directory name, without a module loader.)
_site = os.path.dirname(os.path.dirname(os.path.abspath(embit.__file__)))
_dists = [os.path.basename(d) for d in glob.glob(os.path.join(_site, "embit-*.dist-info"))]
assert _dists == ["embit-0.8.0.dist-info"], f"recorded with embit 0.8.0, found {_dists}"

seed = bip39.mnemonic_to_seed("abandon " * 11 + "about")
root = bip32.HDKey.from_seed(seed)
assert root.my_fingerprint.hex() == "73c5da0a"

lines = [l.split() for l in open(sys.argv[1]) if l.strip()]
assert lines, "no PSBTs dumped"
for kind, hexpsbt in lines:
    psbt = PSBT.parse(bytes.fromhex(hexpsbt))
    psbt.verify(ignore_missing=(kind == "P2tr"))
    assert psbt.serialize().hex() == hexpsbt, f"{kind}: embit re-serializes differently"
    n = len(psbt.inputs)
    unsigned = psbt.tx.serialize()
    signed = psbt.sign_with(root)
    assert signed == n, f"{kind}: signed {signed} of {n} inputs"
    for inp in psbt.inputs:
        assert inp.non_witness_utxo is None or not inp.non_witness_utxo.is_segwit
    tx = finalize_psbt(psbt)
    assert tx is not None, f"{kind}: not finalized"
    utxos = [psbt.utxo(i) for i in range(n)]
    for i, vin in enumerate(tx.vin):
        w = vin.witness.items
        spk = utxos[i].script_pubkey
        if kind == "P2wpkh":
            assert len(w) == 2 and w[0][-1] == 1
            pub = ec.PublicKey.parse(w[1])
            h = tx.sighash_segwit(i, p2pkh_from_p2wpkh(spk), utxos[i].value)
            assert pub.verify(ec.Signature.parse(w[0][:-1]), h), f"{kind} input {i}"
        else:
            assert len(w) == 1 and len(w[0]) == 64
            pub = ec.PublicKey.from_xonly(spk.data[2:])
            h = tx.sighash_taproot(i, [u.script_pubkey for u in utxos], [u.value for u in utxos])
            assert pub.schnorr_verify(ec.SchnorrSig.parse(w[0]), h), f"{kind} input {i}"
        vin.witness.items = []
    assert tx.serialize() == unsigned, f"{kind}: signed tx differs from the unsigned one"
    print(f"{kind}: parsed, verified, re-serialized identically, {signed}/{n} inputs signed, "
          "every signature valid against the carried funding")
print("OK", len(lines), "PSBTs")
