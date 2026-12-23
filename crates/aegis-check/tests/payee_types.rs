//! Payee address-type enrollment rules (`aegis/phone-verifier.md` §4.2, §5.2).
//!
//! Expected addresses and locking scripts come from published vectors:
//! BIP 350 (`SEGWIT_VALID`), BIP 173, BIP 13 / Bitcoin Core `key_io_valid`, and
//! the Bitcoin Wiki version-1 P2PKH example.

mod support;

use aegis_check::address::{address, decode_address, grouped, Network};
use aegis_check::rules::{
    findings, script_kind, verdict, Account, Chain, Decision, DerivedKey, Finding, KeyOrigin,
    ScriptKind, DAY,
};
use aegis_check::state::{Error, External, Method, PayeeAddress, PayeeEntry, State, Store};
use aegis_check::summary::{summarize, Role};
use aegis_check::time::{Clocks, MAX_CLOCK_AHEAD};

const NOW: u64 = 1_800_000_000;

// Published standard vectors: BIP 350 / BIP 173 P2WPKH, BIP 350 P2WSH, BIP 350 P2TR,
// Bitcoin Wiki version-1 P2PKH, and BIP 13 / Bitcoin Core `key_io_valid` P2SH.
const P2WPKH: (&str, &str) = (
    "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
    "0014751e76e8199196d454941c45d1b3a323f1433bd6",
);
const P2WSH: (&str, &str) = (
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
    "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
);
const P2TR: (&str, &str) = (
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
);
const P2PKH: (&str, &str) = (
    "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
    "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
);
const P2SH: (&str, &str) = (
    "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
);

// Published BIP 350 non-standard valid segwit vectors: witness v2 (`bc1z`, 16 B),
// witness v16 (`BC1S`, 2 B), and witness v1 with a 40-byte program (non-32-byte v1).
const BC1Z: (&str, &str) = (
    "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
    "5210751e76e8199196d454941c45d1b3a323",
);
const V16: (&str, &str) = ("BC1SW50QGDZ25J", "6002751e");
const V1_40B: (&str, &str) = (
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
    "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
);

#[derive(Default)]
struct Mem {
    commits: Vec<State>,
}

impl Store for Mem {
    type Error = ();
    fn commit(&mut self, s: &State) -> Result<(), ()> {
        self.commits.push(s.clone());
        Ok(())
    }
}

fn fixture() -> (
    State,
    Account,
    aegis_check::rules::Context,
    aegis_check::rules::Psbt,
) {
    let v = support::lean_vectors()
        .into_iter()
        .find(|v| v.name == "p01_00")
        .expect("p01_00 vector");
    let mut state = State::new(v.ctx.rules.clone());
    state.window = v.ctx.account.window;
    let account = v.ctx.account.clone();
    (state, account, v.ctx, v.psbt)
}

#[test]
fn five_standard_types_enroll_via_add_payee_and_add_address() {
    let standard = [
        (
            "p2wpkh",
            Network::Mainnet,
            P2WPKH,
            ScriptKind::P2wpkh,
            Method::Scanned,
        ),
        (
            "p2wsh",
            Network::Testnet,
            P2WSH,
            ScriptKind::P2wsh,
            Method::TypedAndConfirmed,
        ),
        (
            "p2tr",
            Network::Mainnet,
            P2TR,
            ScriptKind::P2tr,
            Method::Scanned,
        ),
        (
            "p2pkh",
            Network::Mainnet,
            P2PKH,
            ScriptKind::P2pkh,
            Method::TypedAndConfirmed,
        ),
        (
            "p2sh",
            Network::Mainnet,
            P2SH,
            ScriptKind::P2sh,
            Method::Scanned,
        ),
    ];
    let (mut state, account, _, _) = fixture();
    let mut store = Mem::default();
    let clocks = Clocks::new(NOW, NOW);

    for (i, &(name, net, (addr, hex_s), kind, method)) in standard.iter().enumerate() {
        let decoded = decode_address(net, addr).expect("published vector decodes");
        assert_eq!(decoded, support::hex(hex_s));
        assert_eq!(script_kind(&decoded), kind);
        assert!(kind.standard());
        assert_eq!(
            state.add_payee(
                &mut store,
                &account,
                name.into(),
                decoded.clone(),
                method,
                DAY,
                clocks
            ),
            Ok(())
        );
        assert_eq!(store.commits.len(), i + 1);
        assert_eq!(state.payees[i].addresses[0].script, decoded);
    }

    let (mut single, account, _, _) = fixture();
    let mut single_store = Mem::default();
    let first = decode_address(standard[0].1, standard[0].2 .0).expect("first");
    single
        .add_payee(
            &mut single_store,
            &account,
            "all".into(),
            first,
            Method::Scanned,
            DAY,
            clocks,
        )
        .expect("seed");
    for (i, &(_, net, (addr, _), _, method)) in standard[1..].iter().enumerate() {
        let decoded = decode_address(net, addr).expect("vector");
        assert_eq!(
            single.add_address(&mut single_store, &account, "all", decoded, method, clocks),
            Ok(())
        );
        assert_eq!(single_store.commits.len(), i + 2);
    }
    assert_eq!(single.payees[0].addresses.len(), 5);
}

#[test]
fn non_standard_addresses_decode_for_summary_but_are_refused_by_both_add_methods() {
    let (mut state, account, ctx, mut psbt) = fixture();
    let mut store = Mem::default();
    let clocks = Clocks::new(NOW, NOW);
    let alice = decode_address(Network::Mainnet, P2WPKH.0).expect("p2wpkh");
    state
        .add_payee(
            &mut store,
            &account,
            "alice".into(),
            alice,
            Method::Scanned,
            DAY,
            clocks,
        )
        .expect("seed alice");

    for (addr, expected_hex) in [BC1Z, V16, V1_40B] {
        let script = decode_address(Network::Mainnet, addr).expect("BIP 350 vector decodes");
        assert_eq!(script, support::hex(expected_hex));
        assert_eq!(
            address(Network::Mainnet, &script).as_deref(),
            Some(addr.to_ascii_lowercase().as_str())
        );
        assert!(!script_kind(&script).standard());
    }

    // Summary screen (§6) still renders a `bc1z` output address in groups of four.
    let bc1z = support::hex(BC1Z.1);
    psbt.outputs[0].txout.script = bc1z.clone();
    let sum = summarize(&ctx, &psbt, Network::Mainnet);
    assert_eq!(sum.decision, Decision::Reject);
    assert_eq!(sum.outputs[0].role, Role::Unknown);
    assert_eq!(sum.outputs[0].address.as_deref(), Some(BC1Z.0));
    assert_eq!(
        sum.outputs[0].address_grouped.as_deref(),
        Some(grouped(BC1Z.0).as_str())
    );

    // Witness v1 length boundary around P2TR's 32-byte program (`n - 1 = 31`, `n + 1 = 33`).
    let mut v1_31 = vec![0x51, 31];
    v1_31.extend_from_slice(&[0x11; 31]);
    let mut v1_33 = vec![0x51, 33];
    v1_33.extend_from_slice(&[0x22; 33]);

    let refused = [
        ("bc1z", bc1z),
        ("v16", support::hex(V16.1)),
        ("v1_40b", support::hex(V1_40B.1)),
        ("v1_31b", v1_31),
        ("v1_33b", v1_33),
        ("op_return", support::hex("6a0401020304")),
        ("bare", support::hex("51")),
    ];
    let before_state = state.clone();
    let before_commits = store.commits.len();

    for (label, script) in refused {
        for method in [Method::Scanned, Method::TypedAndConfirmed] {
            assert_eq!(
                state.add_payee(
                    &mut store,
                    &account,
                    format!("new_{label}"),
                    script.clone(),
                    method,
                    DAY,
                    clocks,
                ),
                Err(Error::NonStandardScript)
            );
            assert_eq!(state, before_state);
            assert_eq!(store.commits.len(), before_commits);

            assert_eq!(
                state.add_address(
                    &mut store,
                    &account,
                    "alice",
                    script.clone(),
                    method,
                    clocks
                ),
                Err(Error::NonStandardScript)
            );
            assert_eq!(state, before_state);
            assert_eq!(store.commits.len(), before_commits);
        }
    }
}

#[test]
fn non_standard_check_precedes_own_script_and_in_use_and_rules_reject_stored_bc1z() {
    let (mut state, account, ctx, mut psbt) = fixture();
    let mut store = Mem::default();
    let bc1z = support::hex(BC1Z.1);
    let skewed = Clocks::new(NOW + MAX_CLOCK_AHEAD + 1, NOW);

    // 1. Precedence over `OwnScript` (and `ClockAhead`).
    let mut own_account = account.clone();
    own_account.keys.push(DerivedKey {
        chain: Chain::External,
        index: 0,
        script: bc1z.clone(),
        origin: KeyOrigin {
            key: vec![0x02; 33],
            fingerprint: own_account.fingerprint,
            path: vec![0],
        },
    });
    assert_eq!(
        state.add_payee(
            &mut store,
            &own_account,
            "own".into(),
            bc1z.clone(),
            Method::Scanned,
            DAY,
            skewed
        ),
        Err(Error::NonStandardScript)
    );
    assert!(state.payees.is_empty() && store.commits.is_empty());

    // 2. Precedence over `ScriptInUse` and `UnknownPayee` on an already-stored `bc1z` entry.
    state.payees.push(PayeeEntry {
        name: "legacy_bc1z".into(),
        addresses: vec![PayeeAddress {
            script: bc1z.clone(),
            added_at: NOW - 30 * DAY,
            method: Method::Scanned,
        }],
        cooling_off: DAY,
        cap: None,
        day_cap: None,
        month_cap: None,
    });
    let before = state.clone();
    assert_eq!(
        state.add_payee(
            &mut store,
            &account,
            "fresh".into(),
            bc1z.clone(),
            Method::Scanned,
            DAY,
            skewed
        ),
        Err(Error::NonStandardScript)
    );
    for target in ["legacy_bc1z", "missing"] {
        assert_eq!(
            state.add_address(
                &mut store,
                &account,
                target,
                bc1z.clone(),
                Method::Scanned,
                skewed
            ),
            Err(Error::NonStandardScript)
        );
    }
    assert_eq!(state, before);
    assert!(store.commits.is_empty());

    // 3. Payment rules still REJECT outputs to a stored `bc1z` entry past cooling-off.
    psbt.outputs[0].txout.script = bc1z.clone();
    let ext = External {
        now: NOW,
        account: ctx.account.clone(),
        chain: ctx.chain.clone(),
        intended: None,
    };
    let fs = findings(&state.context(ext.clone(), &psbt), &psbt);
    assert_eq!(verdict(&fs), Decision::Reject);
    assert!(fs.contains(&Finding::NonStandardOutput(bc1z.clone())));
    assert_eq!(
        state.confirm(&mut store, ext, &psbt),
        Err(Error::NotApprovable(
            Decision::Reject,
            vec![Finding::NonStandardOutput(bc1z)]
        ))
    );
    assert_eq!(state, before);
    assert!(store.commits.is_empty());
}
