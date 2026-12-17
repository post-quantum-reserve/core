"""Byte-oriented, offline payment checks. No transport, signer or wallet access."""
from policy import Decision, MAX_MONEY, check_outputs, check_totals, require
from embit import ec, script
from embit.transaction import Transaction, TransactionInput, SIGHASH
from embit.bip32 import HDKey, HDError
from embit.networks import NETWORKS
from embit.descriptor.checksum import add_checksum

# secp256k1 group order; BIP 146 LOW_S requires s <= ORDER // 2.
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def low_s(der):
    """True when a strict-DER ECDSA signature has s <= ORDER // 2."""
    rlen = der[3]
    slen = der[5 + rlen]
    return int.from_bytes(der[6 + rlen:6 + rlen + slen], 'big') <= ORDER // 2

BASE = [0x80000054, 0x80000001, 0x80000000]
NETWORK = 'regtest'


def descriptors(account):
    return [add_checksum(f'wpkh({account}/{branch}/*)') for branch in (0, 1)]


def derive(key, path):
    require(len(path) == len(BASE)+2 and path[:3] == BASE and
            all(type(i) is int for i in path) and path[3] in (0, 1) and
            0 <= path[4] < 2**31, 'account path')
    return script.p2wpkh(key.derive(path[3:])).data


def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 100_000, 'transaction size')
    try:
        tx = Transaction.parse(raw)
    except Exception as exc:
        raise ValueError('malformed transaction') from exc
    require(tx.serialize() == raw, 'noncanonical transaction')
    return tx


def coin_for(vin, previous):
    prev = parse(previous[vin.txid[::-1]])
    require(prev.hash() == vin.txid[::-1], 'previous transaction hash')
    require(vin.vout < len(prev.vout) and not vin.script_sig.data, 'prevout or scriptSig')
    coin = prev.vout[vin.vout]
    require(0 < coin.value <= MAX_MONEY, 'funding amount')
    return coin


REFUSED = (TypeError, ValueError, IndexError, OverflowError, AttributeError, HDError)


def pre_sign(instruction, descriptor, previous, unsigned):
    """Only match returns bytes. The caller supplies the authenticated records."""
    # A definite violation takes precedence over missing evidence, so the
    # proposal's own profile is checked before any instruction field is read.
    try:
        tx = _profile(unsigned)
    except REFUSED as exc:
        return Decision('reject', str(exc))
    if instruction is None or descriptor is None or previous is None:
        return Decision('hold', 'missing instruction, descriptor or funding evidence')
    try:
        return _assess(instruction, descriptor, previous, tx, unsigned)
    except KeyError:
        return Decision('hold', 'missing instruction field or funding evidence')
    except REFUSED as exc:
        return Decision('reject', str(exc))


def _profile(unsigned):
    tx = parse(unsigned)
    require(not tx.is_segwit, 'witness in proposal')
    require(tx.version == 2, 'version')
    require(tx.locktime == 0, 'locktime')
    require(1 <= len(tx.vin) <= 3 and len(tx.vout) == 2, 'shape')
    require(len({(v.txid,v.vout) for v in tx.vin}) == len(tx.vin), 'duplicate input')
    for vin in tx.vin:
        require(vin.sequence == 0xffffffff, 'sequence')
        require(not vin.script_sig.data, 'scriptSig')
    require(all(0 < o.value <= MAX_MONEY for o in tx.vout), 'output amount')
    require(sum(o.value for o in tx.vout) <= MAX_MONEY, 'output amount')
    return tx


def _assess(intent, descriptor, previous, tx, unsigned):
    require(intent['network'] == NETWORK, 'network')
    account = intent['account']
    require(descriptor == descriptors(account), 'account descriptor')
    try:
        key = HDKey.from_base58(account)
    except Exception as exc:
        raise ValueError('account encoding') from exc
    require(not key.is_private and key.version == NETWORKS[NETWORK]['xpub']
            and key.depth == len(BASE) and key.child_number == BASE[-1], 'account origin')
    require(len(tx.vin) == len(intent['inputs']), 'shape')
    for field in ('amount', 'fee_cap', 'debit_cap'):
        value = intent[field]
        require(type(value) is int and 0 <= value <= MAX_MONEY, field)
    pay = bytes.fromhex(intent['recipient_script'])
    require(pay.hex() == intent['recipient_script'], 'recipient script')
    change = derive(key, BASE + [1, intent['change_index']])
    require(len(pay) == 22 and script.Script(pay).script_type() == "p2wpkh" and pay != change, 'recipient script')
    retained = check_outputs(intent, [(o.script_pubkey.data, o.value) for o in tx.vout], pay, change)
    total = 0
    missing = False
    for vin, item in zip(tx.vin, intent['inputs']):
        require(type(item['vout']) is int and vin.vout == item['vout'] and
                vin.txid.hex() == item['txid'], 'outpoint')
        derived = derive(key, item['path'])
        require(derived != change, 'reused input as change')
        if vin.txid[::-1] not in previous:
            missing = True
            continue
        coin = coin_for(vin, previous)
        require(coin.script_pubkey.data == derived, 'input ownership')
        total += coin.value
    if missing:
        return Decision('hold', 'missing previous transaction')
    fee, debit = check_totals(intent, total, retained)
    return Decision('match', 'policy satisfied', unsigned, fee, debit)


def post_sign(approved, previous, signed):
    """Pass only the immutable bytes returned by a matching pre_sign decision."""
    tx = parse(signed)
    bare = Transaction(tx.version,
                       [TransactionInput(v.txid,v.vout,v.script_sig,v.sequence) for v in tx.vin],
                       tx.vout,tx.locktime)
    require(bare.serialize() == approved, 'approval mismatch')
    require(tx.vin and all(len(v.witness.items) == 2 for v in tx.vin), 'witness count')
    require(len({(v.txid,v.vout) for v in tx.vin}) == len(tx.vin), 'duplicate input')
    for j, vin in enumerate(tx.vin):
        require(vin.txid[::-1] in previous, 'missing funding')
        coin = coin_for(vin, previous)
        sig, key = vin.witness.items
        require(len(key) == 33 and key[0] in (2,3), 'funding script')
        try:
            pub = ec.PublicKey.parse(key)
        except Exception as exc:
            raise ValueError('funding script') from exc
        require(coin.script_pubkey == script.p2wpkh(pub), 'funding script')
        require(sig and sig[-1] == SIGHASH.ALL, 'signature scope')
        digest = tx.sighash_segwit(j,script.p2pkh(pub),coin.value,SIGHASH.ALL)
        try:
            signature = ec.Signature.parse(sig[:-1])
            valid = signature.serialize() == sig[:-1] and low_s(sig[:-1]) and \
                pub.verify(signature,digest)
        except Exception as exc:
            raise ValueError(f'invalid signature {j}') from exc
        require(valid, f'invalid signature {j}')
    return tx
