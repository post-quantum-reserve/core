"""Writes spend_signatures.json: payments to sign with real SLH-DSA keys, and the node's answer to each.

Only the encoding and the messages to sign are computed here, again from
rfcs/specs/wave2-tier1-consensus.md (sections 4.1 to 4.4). They share no code with the Rust. The
answers are given for each case by hand. Standard library only. Run it with no arguments; the output
goes to standard output.

The test makes the signatures, which take 7,856 bytes each. PUBLIC holds the public keys that SLH-DSA
derives from SEEDS. The test derives them again and compares.

Answers:
  valid
  key         every signature is valid for the scheme and public key next to it, but one or
              both of these pairs are not the ones that their coins commit to
  signature   every coin commits to the scheme and public key shown, but one signature is wrong
"""

import hashlib
import json
import struct


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def sha3(tag, data):
    return hashlib.sha3_256(bytes([tag]) + data).digest()


SHA2, SHAKE = 1, 2
# SK.seed, SK.prf and PK.seed.
SEEDS = {name: bytes(range(48 * i, 48 * i + 48)) for i, name in enumerate("abcd")}
SCHEMES = {"a": SHA2, "b": SHA2, "c": SHAKE, "d": SHAKE}
PUBLIC = {
    "a": "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c",
    "b": "505152535455565758595a5b5c5d5e5f9fb96096dc8e32053f5c1a1b007d4bde",
    "c": "808182838485868788898a8b8c8d8e8f5030ca3783d386bc38bb82b8c858aa73",
    "d": "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfdc64c55ce39d0fb8ab65db03f1a3a7c6",
}
PUBLIC = {name: bytes.fromhex(key) for name, key in PUBLIC.items()}
KEYS = [
    {
        "name": name,
        "scheme_id": str(SCHEMES[name]),
        "seeds": SEEDS[name].hex(),
        "pubkey": PUBLIC[name].hex(),
    }
    for name in SCHEMES
]
# The same bytes under the wrong scheme. Nobody can sign for these.
SCHEMES |= {"a as shake": SHAKE, "c as sha2": SHA2}
PUBLIC |= {"a as shake": PUBLIC["a"], "c as sha2": PUBLIC["c"]}


def locking_digest(scheme, public):
    return sha3(0x30, bytes([0x00, scheme]) + public)


def pay(atoms, to):
    return b"\x00" + u64(atoms) + to


def burn(atoms, payload):
    return b"\x01" + u64(atoms) + bytes([len(payload)]) + payload


# A coin is (txid, vout, atoms, locking digest), an input is (coin, min_input_age_blocks).
def base_tx(min_height, inputs, outputs):
    named = [txid + u32(vout) + u32(age) for (txid, vout, _, _), age in inputs]
    head = b"\x01" + u32(1) + u64(min_height)
    counts = bytes([len(inputs)]), bytes([len(outputs)])
    return head + counts[0] + b"".join(named) + counts[1] + b"".join(outputs)


def atoms_out(outputs):
    return sum(struct.unpack("<Q", output[1:9])[0] for output in outputs)


def preimage(network, min_height, inputs, outputs, index, scheme):
    def digest(tag, items):
        return sha3(tag, u32(len(items)) + b"".join(items))

    total = sum(atoms for (_, _, atoms, _), _ in inputs)
    parts = [
        b"\x20",
        network,
        u32(1),
        u64(min_height),
        digest(0x21, [txid + u32(vout) for (txid, vout, _, _), _ in inputs]),
        digest(0x22, [u64(atoms) for (_, _, atoms, _), _ in inputs]),
        digest(0x23, [to for (_, _, _, to), _ in inputs]),
        digest(0x24, [u32(age) for _, age in inputs]),
        digest(0x25, outputs),
        u64(total),
        u64(total - atoms_out(outputs)),
        u32(index),
        bytes([scheme, 0x00, 0x00]),
    ]
    out = b"".join(parts)
    assert len(out) == 228
    return out


def message(*args):
    return hashlib.sha3_256(preimage(*args)).digest()


# Vector S-1 of section 4.4.1.
G_0 = bytes.fromhex("1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3")
S_1 = [((b"\x11" * 32, 0, 5000, b"\xaa" * 32), 0), ((b"\x22" * 32, 3, 7000, b"\xbb" * 32), 720)]
S_1_MESSAGE = message(G_0, 0, S_1, [pay(9000, b"\xcc" * 32), burn(1000, b"pqr")], 1, SHA2)
assert S_1_MESSAGE.hex() == "359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0"

NETWORK = b"\x5e" * 32
COINS = {
    name: (
        bytes([0x10 + i]) * 32,
        0x0301 + i,
        5000 + 1001 * i,
        locking_digest(SCHEMES[name], PUBLIC[name]),
    )
    for i, name in enumerate(["a", "c", "a as shake", "c as sha2"])
}
OUTPUTS = [pay(3000, b"\xcc" * 32), burn(70, b"pqr"), pay(900, b"\xdd" * 32)]
ROWS = []


def row(answer, name, coins, shown, wrong=None, min_height=1, outputs=OUTPUTS):
    """`shown` names the key that each input shows. It signs too, except as `wrong` says for an input:
    the signer, how it signs and what (the test explains the ways to sign)."""
    inputs = [(COINS[coin], i % 2) for i, coin in enumerate(coins)]

    def exact(index, network=NETWORK):
        return preimage(network, min_height, inputs, outputs, index, SCHEMES[shown[index]])

    witness = []
    for index, key in enumerate(shown):
        change = (wrong or {}).get(index, {})
        signed = change.get("message", lambda exact, i: hashlib.sha3_256(exact(i)).digest())
        witness.append(
            {
                "scheme_id": str(SCHEMES[key]),
                "pubkey": PUBLIC[key].hex(),
                "signer": change.get("signer", key),
                "how": change.get("how", "pure"),
                "message": signed(exact, index).hex(),
            }
        )
    ROWS.append(
        {
            "name": name,
            "answer": answer,
            "fee": str(sum(coin[2] for coin, _ in inputs) - atoms_out(outputs)),
            "base_tx": base_tx(min_height, inputs, outputs).hex(),
            "witness": witness,
        }
    )


row("valid", "SHA2 key", ["a"], ["a"])
row("valid", "SHAKE key", ["c"], ["c"])
row("valid", "SHA2 key, then SHAKE key", ["a", "c"], ["a", "c"])
row("valid", "SHAKE key, then SHA2 key", ["c", "a"], ["c", "a"])
row("valid", "no lock and no fee", ["a"], ["a"], min_height=0, outputs=[pay(5000, b"\xcc" * 32)])

# Section 4.4 point 3: a valid signature by another key, and one under the other scheme for a coin
# that commits to the same 32 bytes.
row("key", "another SHA2 key, first input", ["a", "c"], ["b", "c"])
row("key", "another SHA2 key, last input", ["c", "a"], ["c", "b"])
row("key", "another SHAKE key, first input", ["c", "a"], ["d", "a"])
row("key", "another SHAKE key, last input", ["a", "c"], ["a", "d"])
row("key", "each other's keys", ["a", "c"], ["c", "a"])
row("key", "same key bytes, SHAKE coin, SHA2 signature", ["a as shake"], ["a"])
row("key", "same key bytes, SHA2 coin, SHAKE signature", ["c as sha2"], ["c"])


def signature_row(name, coins, index, **change):
    """One signature is wrong, the one of input `index`."""
    row("signature", f"{name}, {coins[index]} at {index}", coins, coins, {index: change})


for index, key in enumerate("ac"):
    pair = ["a", "c"]
    signature_row("the preimage itself is signed", pair, index, message=lambda exact, i: exact(i))
    signature_row(
        "signed for another network",
        pair,
        index,
        message=lambda exact, i: hashlib.sha3_256(exact(i, b"\x5f" * 32)).digest(),
    )
    for how in ["context", "pre-hash", "internal"]:
        signature_row(f"signed in another way ({how})", pair, index, how=how)
    signer = {"a": "b", "c": "d"}[key]
    for pair in [["a", "c"], ["c", "a"]]:
        at = pair.index(key)
        signature_row("signed by another key", pair, at, signer=signer)
        for how in ["first bit", "last bit"]:
            signature_row(f"{how} is wrong", pair, at, how=how)
# These signatures are valid for the bytes of the key, but not under the scheme that the coin and the
# input name.
signature_row("signed under the other scheme", ["a as shake"], 0, signer="a")
signature_row("signed under the other scheme", ["c as sha2"], 0, signer="c")


def json_coin(coin):
    txid, vout, atoms, digest = coin
    return {
        "txid": txid.hex(),
        "vout": str(vout),
        "amount": str(atoms),
        "locking_digest": digest.hex(),
        "create_height": "0",
        "coinbase": False,
    }


def lines(items):
    return "[\n" + ",\n".join("  " + json.dumps(item) for item in items) + "\n ]"


print(f'{{"genesis_id": "{NETWORK.hex()}",')
print(f' "keys": {lines(KEYS)},')
print(f' "coins": {lines([json_coin(coin) for coin in COINS.values()])},')
print(f' "rows": {lines(ROWS)}}}')
