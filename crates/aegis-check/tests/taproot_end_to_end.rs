//! A BIP 86 account end to end: the enrolled xpub's derived Taproot scripts
//! (BIP 341 tweak) on the funding and change, the untweaked 32-byte keys in
//! the BIP 371 fields, written as PSBT bytes and checked by `check_bytes`.
//! Keys and scripts come from the BIP 86 test vectors (see derivation.rs).

mod support;

use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::check_bytes;
use aegis_check::rules::*;
use aegis_check::tx::{self, Tx, TxIn};
use support::hex;

const H: u32 = 0x8000_0000;
const NOW: u64 = 1_800_000_000;
const FP: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];

fn enrollment() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2tr,
        xpub: Xpub::parse("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ").unwrap(),
        fingerprint: FP,
        account_path: vec![86 + H, H, H],
    }
}

fn payee() -> Vec<u8> {
    hex("00146666666666666666666666666666666666666666")
}

fn context(e: &Enrollment) -> Context {
    let fund = e.derive(Chain::External, 0).unwrap().script;
    Context {
        now: NOW,
        account: e.account(
            PerChain {
                external: Some(0),
                internal: None,
            },
            PerChain {
                external: 20,
                internal: 20,
            },
        ),
        payees: vec![Payee {
            name: "payee".into(),
            scripts: vec![payee()],
            enrolled_at: NOW - 30 * 86400,
            cooling_off: 86400,
            cap: None,
            day_cap: None,
            month_cap: None,
        }],
        rules: Rules {
            fee_rate_cap: 50,
            fee_cap: 20_000,
            payment_cap: 1_000_000,
            day_cap: 1_000_000,
            month_cap: 10_000_000,
            allow_rbf: true,
        },
        history: vec![],
        chain: ChainState {
            tip: 200,
            synced_at: NOW - 60,
            utxos: vec![],
            used: vec![fund],
            reserved: vec![],
            confirmations: vec![],
            mtp: NOW - 3600,
        },
        intended: Some(Intended {
            payee: "payee".into(),
            amount: 50_000,
            script: Some(payee()),
        }),
        hold: None,
    }
}

fn record(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], value: &[u8]) {
    let mut key = vec![key_type];
    key.extend_from_slice(key_data);
    tx::write_var_bytes(out, &key);
    tx::write_var_bytes(out, value);
}

/// `TAP_BIP32_DERIVATION` value: no leaf hashes, then fingerprint and path.
fn tap_origin(path: &[u32]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend(FP);
    for p in path {
        v.extend(p.to_le_bytes());
    }
    v
}

/// PSBT v0 spending External/0 to the payee, with change to `change`, whose
/// BIP 371 fields carry `change_key` (normally the change's own internal key).
fn psbt(e: &Enrollment, change: (Chain, u32), change_key: &[u8]) -> Vec<u8> {
    let inp = e.derive(Chain::External, 0).unwrap();
    let chg = e.derive(change.0, change.1).unwrap();
    let unsigned = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x77; 32],
                vout: 0,
            },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: payee(),
            },
            TxOut {
                value: 49_000,
                script: chg.script.clone(),
            },
        ],
        locktime: 0,
    };
    let mut out = b"psbt\xff".to_vec();
    record(&mut out, 0x00, &[], &unsigned.serialize_no_witness());
    out.push(0);
    let mut wu = Vec::new();
    tx::write_txout(
        &mut wu,
        &TxOut {
            value: 100_000,
            script: inp.script.clone(),
        },
    );
    record(&mut out, 0x01, &[], &wu);
    record(
        &mut out,
        0x16,
        &inp.origin.key,
        &tap_origin(&inp.origin.path),
    );
    record(&mut out, 0x17, &[], &inp.origin.key);
    out.push(0);
    out.push(0);
    record(&mut out, 0x05, &[], change_key);
    record(&mut out, 0x07, change_key, &tap_origin(&chg.origin.path));
    out.push(0);
    out
}

#[test]
fn bip86_account_matches_and_tampering_does_not() {
    let e = enrollment();
    let ctx = context(&e);
    let chg = e.derive(Chain::Internal, 0).unwrap();
    // Honest: the change's own untweaked x-only key in both BIP 371 fields.
    let (d, fs) = check_bytes(&ctx, &psbt(&e, (Chain::Internal, 0), &chg.origin.key));
    assert_eq!(d, Decision::Matched, "{fs:?}");
    // The tweaked output key in place of the internal key does not match.
    let tweaked = chg.script[2..].to_vec();
    let (d, fs) = check_bytes(&ctx, &psbt(&e, (Chain::Internal, 0), &tweaked));
    assert_eq!(d, Decision::Reject, "{fs:?}");
    // Change to an owner script outside the window is an unknown output.
    let far = e.derive(Chain::Internal, 25).unwrap();
    let (d, fs) = check_bytes(&ctx, &psbt(&e, (Chain::Internal, 25), &far.origin.key));
    assert_eq!(d, Decision::Reject, "{fs:?}");
    assert!(
        fs.iter().any(|f| matches!(f, Finding::UnknownOutput(_))),
        "{fs:?}"
    );
}
