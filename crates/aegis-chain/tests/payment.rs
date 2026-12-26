//! Payments created on the phone (`aegis/phone-verifier.md` §3.5): which coins
//! are spent, the fee and the change, and the unchanged checker's decision on
//! every payment built.
//!
//! Accounts are the published BIP 84 and BIP 86 test accounts. Fees are worked
//! by hand from BIP 141 sizes, with the §5.2 nominal witnesses. For P2WPKH in
//! and out: 1 input and 1 output is 4·82 + 109 = 437 weight units, 110 vB; a
//! second P2WPKH output adds 124 (561, 141 vB); each further input adds
//! 4·41 + 107 = 271 (832, 208 vB; 1103, 276 vB). So at 10 sat/vB an input costs
//! 677.5 sats.

use std::sync::OnceLock;

use aegis_chain::exposure::coins_left_behind;
use aegis_chain::payment::{build_move, build_payment, BuildError, Move, MoveError, Payment};
use aegis_chain::wallet::{Snapshot, UsedScript, WalletTx};
use aegis_chain::{from_hex, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::relay::{rebuild_bytes, unsigned_tx, write_psbt_v0};
use aegis_check::rules::*;
use aegis_check::state::{
    ApprovalRecord, External, Method, PayeeAddress, PayeeEntry, State, Status, Store,
};
use aegis_check::time::Clocks;
use aegis_check::tx::{Tx, TxIn};
use aegis_check::{check_bytes, decode, DecodeResult};

const NOW: u64 = 1_800_000_000;
const TIP: u64 = 1_000;
const HARD: u32 = 0x8000_0000;
/// 10 sat/vB.
const TEN: u64 = 10_000;
const E: Chain = Chain::External;
const I: Chain = Chain::Internal;

fn payee() -> Vec<u8> {
    from_hex("00146666666666666666666666666666666666666666").unwrap()
}

fn enrollment(kind: ScriptKind) -> Enrollment {
    let (xpub, purpose) = match kind {
        ScriptKind::P2tr => ("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ", 86),
        _ => ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs", 84),
    };
    Enrollment {
        kind,
        xpub: Xpub::parse(xpub).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![purpose + HARD, HARD, HARD],
    }
}

/// Indices the tests derive on each chain.
const KEYS: u32 = 40;

/// Every key the tests use, derived once per account type (derivation is slow
/// in debug builds, and the generated test builds hundreds of wallets).
fn keys(kind: ScriptKind) -> &'static [DerivedKey] {
    static WPKH: OnceLock<Vec<DerivedKey>> = OnceLock::new();
    static TR: OnceLock<Vec<DerivedKey>> = OnceLock::new();
    let cell = if kind == ScriptKind::P2tr { &TR } else { &WPKH };
    cell.get_or_init(|| {
        let none = PerChain {
            external: None,
            internal: None,
        };
        let window = PerChain {
            external: KEYS,
            internal: KEYS,
        };
        enrollment(kind).account(none, window).keys
    })
}

/// A wallet history, the phone's state and the account.
struct World {
    kind: ScriptKind,
    state: State,
    txs: Vec<WalletTx>,
}

impl World {
    fn new(kind: ScriptKind) -> World {
        let mut state = State::new(Rules {
            fee_rate_cap: 50,
            fee_cap: 20_000,
            payment_cap: 100_000_000,
            day_cap: 100_000_000,
            month_cap: 100_000_000,
            allow_rbf: true,
        });
        state.payees.push(PayeeEntry {
            name: "Alice".into(),
            addresses: vec![PayeeAddress {
                script: payee(),
                added_at: NOW - 30 * DAY,
                method: Method::Scanned,
            }],
            cooling_off: DAY,
            cap: None,
            day_cap: None,
            month_cap: None,
        });
        World {
            kind,
            state,
            txs: Vec::new(),
        }
    }

    fn script(&self, c: Chain, i: u32) -> Vec<u8> {
        let of = |k: &&DerivedKey| k.chain == c && k.index == i;
        keys(self.kind).iter().find(of).unwrap().script.clone()
    }

    /// The account table for `snap`, as `Snapshot::account` derives it.
    fn account(&self, snap: &Snapshot) -> Account {
        let mut a = Account {
            kind: self.kind,
            fingerprint: enrollment(self.kind).fingerprint,
            keys: Vec::new(),
            highest_used: snap.highest_used,
            window: self.state.window,
        };
        let inside = |k: &&DerivedKey| (k.index as u64) < bound(&a, k.chain);
        a.keys = keys(self.kind).iter().filter(inside).cloned().collect();
        a
    }

    /// Add a transaction, with a locktime that makes its txid unique.
    fn add(&mut self, height: Option<u64>, spends: &[OutPoint], pays: &[(u64, Vec<u8>)]) -> Txid {
        let foreign = [OutPoint {
            txid: [0xee; 32],
            vout: self.txs.len() as u32,
        }];
        let spends = if spends.is_empty() { &foreign } else { spends };
        let tx = Tx {
            version: 2,
            inputs: spends
                .iter()
                .map(|o| TxIn {
                    prevout: *o,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: Vec::new(),
                })
                .collect(),
            outputs: pays
                .iter()
                .map(|(value, script)| TxOut {
                    value: *value,
                    script: script.clone(),
                })
                .collect(),
            locktime: self.txs.len() as u32,
        };
        let txid = tx.txid();
        self.txs.push(WalletTx {
            txid,
            raw: tx.serialize(),
            tx,
            height,
            proof: None,
        });
        txid
    }

    /// A confirmed coin in a transaction of its own.
    fn coin(&mut self, c: Chain, i: u32, value: u64) -> OutPoint {
        let s = self.script(c, i);
        OutPoint {
            txid: self.add(Some(900), &[], &[(value, s)]),
            vout: 0,
        }
    }

    fn snapshot(&self) -> Snapshot {
        let mut used = Vec::new();
        let mut highest = PerChain {
            external: None,
            internal: None,
        };
        for c in [E, I] {
            for i in 0..KEYS {
                let script = self.script(c, i);
                let paid = |t: &&WalletTx| t.tx.outputs.iter().any(|o| o.script == script);
                if !self.txs.iter().any(|t| paid(&t)) {
                    continue;
                }
                let confirmed = self.txs.iter().filter(paid).any(|t| t.height.is_some());
                if confirmed {
                    match c {
                        E => highest.external = Some(i),
                        I => highest.internal = Some(i),
                    }
                }
                used.push(UsedScript {
                    chain: c,
                    index: i,
                    script,
                    confirmed,
                });
            }
        }
        Snapshot {
            network: Network::Regtest,
            tip_height: TIP,
            tip_hash: [0xaa; 32],
            mtp: NOW - 3600,
            synced_at: NOW - 60,
            highest_used: highest,
            window: self.state.window,
            used,
            txs: self.txs.clone(),
        }
    }

    fn build_with(&self, p: &Payment) -> Result<Vec<u8>, BuildError> {
        let snap = self.snapshot();
        let account = self.account(&snap);
        build_payment(&snap, &account, &self.state, NOW, p, &[])
    }

    fn build(&self, amount: u64, sat_per_kvb: u64) -> Result<Built, BuildError> {
        self.build_with(&pay(amount, sat_per_kvb))
            .map(|bytes| self.checked(bytes, amount))
    }

    /// The unchanged checker's context for `bytes` as an intended payment.
    fn context(&self, bytes: &[u8], amount: u64) -> Context {
        let snap = self.snapshot();
        let ext = External {
            now: NOW,
            account: self.account(&snap),
            chain: snap.chain_state(self.state.window, Vec::new()),
            intended: Some(Intended {
                payee: "Alice".into(),
                amount,
                script: Some(payee()),
            }),
        };
        self.state.context(ext, &psbt(bytes))
    }

    /// Check a built payment: MATCH, and Relay can rebuild it for the signer.
    fn checked(&self, bytes: Vec<u8>, amount: u64) -> Built {
        let snap = self.snapshot();
        let ctx = self.context(&bytes, amount);
        assert_eq!(check_bytes(&ctx, &bytes), (Decision::Matched, vec![]));
        let relay = rebuild_bytes(&ctx, &bytes, &snap.prev_txs()).expect("Relay rebuild");
        let p = psbt(&bytes);
        let funds = funding_outputs(&ctx, &p).unwrap();
        let left = coins_left_behind(
            &snap,
            p.inputs
                .iter()
                .zip(&funds)
                .map(|(i, f)| (i.prevout, f.script.as_slice())),
        );
        // The builder's bound on what the signer receives holds.
        let previous = |i: &Input| {
            let t = snap.txs.iter().find(|t| t.txid == i.prevout.txid).unwrap();
            t.tx.serialize_no_witness().len()
        };
        let sent: usize = match self.kind {
            ScriptKind::P2tr => 0,
            _ => p.inputs.iter().map(previous).sum(),
        };
        assert!(relay.len() <= 300 + 200 * p.inputs.len() + sent);
        let total: u64 = funds.iter().map(|f| f.value).sum();
        let out: u64 = p.outputs.iter().map(|o| o.txout.value).sum();
        Built {
            inputs: p.inputs.iter().map(|i| i.prevout).collect(),
            fee: total - out,
            change: p
                .outputs
                .iter()
                .find(|o| o.txout.script != payee())
                .map(|o| (o.txout.value, o.txout.script.clone())),
            left: left.iter().map(|l| l.amount).sum(),
            nominal_vsize: nominal_vsize(self.kind, &p),
            relay_len: relay.len() as u64,
            bytes,
        }
    }

    fn approve(&mut self, status: Status, inputs: Vec<OutPoint>, reserved: Vec<Vec<u8>>) {
        self.state.approvals.push(ApprovalRecord {
            txid: [self.state.approvals.len() as u8 + 1; 32],
            confirmed_at: NOW - 600,
            debit: 0,
            paid: Vec::new(),
            reserved,
            inputs,
            status,
            hold: None,
            release_at: 0,
            intended: None,
        });
    }
}

#[derive(Debug, PartialEq)]
struct Built {
    inputs: Vec<OutPoint>,
    fee: u64,
    change: Option<(u64, Vec<u8>)>,
    left: Amount,
    nominal_vsize: u64,
    relay_len: u64,
    bytes: Vec<u8>,
}

fn pay(amount: u64, sat_per_kvb: u64) -> Payment {
    Payment {
        script: payee(),
        amount,
        sat_per_kvb,
        use_committed: false,
        max_signer_bytes: 4 * 1024 * 1024,
    }
}

fn psbt(bytes: &[u8]) -> Psbt {
    match decode(bytes) {
        DecodeResult::Ok(p) => p,
        e => panic!("undecodable: {e:?}"),
    }
}

fn sorted(mut v: Vec<OutPoint>) -> Vec<OutPoint> {
    v.sort();
    v
}

#[test]
fn every_worthwhile_coin_on_the_address_is_spent() {
    let mut w = World::new(ScriptKind::P2wpkh);
    // An input costs 677.5 sats at 10 sat/vB: 678 is worth spending, 677 not.
    let a = w.coin(E, 0, 100_000);
    let b = w.coin(E, 0, 50_000);
    let c = w.coin(E, 0, 678);
    w.coin(E, 0, 677);
    let r = w.build(60_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![a, b, c]));
    assert_eq!(r.fee, 2_760);
    // 100,000 + 50,000 + 678 − 60,000 − 2,760.
    assert_eq!(r.change, Some((87_918, w.script(I, 0))));
    assert_eq!(r.left, 677);
}

#[test]
fn taproot_sizes_and_input_cost() {
    let mut w = World::new(ScriptKind::P2tr);
    // An input is 4·41 + 66 = 230 weight units: 575 sats at 10 sat/vB.
    let a = w.coin(E, 0, 100_000);
    let b = w.coin(E, 0, 576);
    w.coin(E, 0, 575);
    let r = w.build(60_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![a, b]));
    // 4·(4+1+82+1+31+43+4) + 2 + 132 = 798 weight units, 200 vB.
    assert_eq!(r.fee, 2_000);
    assert_eq!(r.change, Some((38_576, w.script(I, 0))));
}

#[test]
fn one_address_is_preferred_with_the_fewest_inputs() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let big = w.coin(E, 0, 90_000);
    let small = w.coin(E, 1, 80_000);
    let pair = [w.coin(E, 2, 39_000), w.coin(E, 2, 38_000)];
    // 77,000 is the smallest total that covers 50,000 but takes two inputs.
    assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![small]);
    // Two addresses are needed for 120,000: the two largest totals.
    let r = w.build(120_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![big, small]));
    assert_eq!((r.fee, r.left), (2_080, 0));
    // All three for 200,000, with every coin of the pair.
    let r = w.build(200_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![big, small, pair[0], pair[1]]));
    // Once 0/0 has been spent from, its key is public already, so its coin
    // goes before the smaller one on an address still hidden.
    let old = w.coin(E, 0, 5_000);
    w.add(Some(950), &[old], &[(4_000, payee())]);
    assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![big]);
}

#[test]
fn the_fee_cap_leaves_coins_and_the_warning_shows_them() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let a = w.coin(E, 0, 100_000);
    let b = w.coin(E, 0, 60_000);
    w.coin(E, 0, 50_000);
    // Two inputs cost 2,080, three 2,760.
    w.state.rules.fee_cap = 2_080;
    let r = w.build(110_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![a, b]));
    assert_eq!((r.fee, r.left), (2_080, 50_000));
    // One coin would cover 50,000; the second is swept because it fits.
    let r = w.build(50_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![a, b]));
    assert_eq!(r.left, 50_000);
    // One satoshi less and the second input no longer fits.
    w.state.rules.fee_cap = 2_079;
    assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![a]);
    assert_eq!(w.build(110_000, TEN), Err(BuildError::OverFeeOrSizeLimit));
    // An address that can be spent whole goes first, and nothing is left.
    let whole = w.coin(E, 1, 90_000);
    let r = w.build(50_000, TEN).unwrap();
    assert_eq!((r.inputs, r.left), (vec![whole], 0));
}

#[test]
fn addresses_too_large_for_the_fee_cap_are_passed_over() {
    let mut w = World::new(ScriptKind::P2wpkh);
    for _ in 0..3 {
        w.coin(E, 0, 60_000);
    }
    let b = w.coin(E, 1, 50_000);
    let c = w.coin(E, 2, 40_000);
    w.state.rules.fee_cap = 2_080;
    // 0/0 has the largest total but needs three inputs; 0/1 and 0/2 fit whole.
    let r = w.build(80_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![b, c]));
    assert_eq!(r.left, 0);
}

#[test]
fn standard_size_limits_the_inputs() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let s = w.script(E, 0);
    let many: Vec<_> = (0..1_500).map(|_| (1_000, s.clone())).collect();
    w.add(Some(900), &[], &many);
    w.state.rules.fee_cap = 1_000_000;
    // Every input repeats the 46 kB previous transaction; lift that limit.
    let mut p = pay(100_000, 1_000);
    p.max_signer_bytes = u64::MAX;
    let r = w.checked(w.build_with(&p).unwrap(), 100_000);
    // With 72-byte signatures, the longest a signer may return,
    // 4·(4+3+1+31+31+4) + 2 + 272·n ≤ 400,000 gives n ≤ 1,469.
    assert_eq!(r.inputs.len(), 1_469);
    // The fee still uses the nominal size: 298 + 271·1,469 = 398,397.
    assert_eq!(r.fee, 99_600);
    assert_eq!(r.left, 31_000);
}

#[test]
fn change_at_dust_and_remainder_to_fee() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.coin(E, 0, 60_000);
    // 60,000 − 1,410 − 294 = 58,296 leaves change of exactly the dust limit.
    let r = w.build(58_296, TEN).unwrap();
    assert_eq!((r.fee, r.change), (1_410, Some((294, w.script(I, 0)))));
    let r = w.build(58_297, TEN).unwrap();
    assert_eq!((r.fee, r.change), (1_703, None));
    // At the fee-rate cap the remainder cannot go to the fee.
    w.state.rules.fee_rate_cap = 10;
    assert_eq!(w.build(58_297, TEN), Err(BuildError::ChangeTooSmall));
    assert_eq!(w.build(58_899, TEN), Err(BuildError::ChangeTooSmall));
    let r = w.build(58_900, TEN).unwrap();
    assert_eq!((r.fee, r.change), (1_100, None));
    assert_eq!(
        w.build(58_901, TEN),
        Err(BuildError::Insufficient {
            short_by: 1,
            committed: 0
        })
    );
    // Another coin makes room for change.
    w.coin(E, 1, 10_000);
    let r = w.build(58_297, TEN).unwrap();
    assert_eq!((r.inputs.len(), r.fee), (2, 2_080));
}

#[test]
fn unusable_coins_are_left_out() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let s = w.script(E, 0);
    // Unconfirmed; spent and confirmed; spent, still unconfirmed.
    w.add(None, &[], &[(1_000_000, s.clone())]);
    let gone = w.coin(E, 1, 1_000_000);
    w.add(Some(950), &[gone], &[(1, payee())]);
    let pending = w.coin(E, 2, 1_000_000);
    w.add(None, &[pending], &[(1, payee())]);
    assert_eq!(
        w.build(50_000, TEN),
        Err(BuildError::Insufficient {
            // Nothing usable: the amount and a transaction with no input,
            // 4·41 + 2 = 166 weight units, 42 vB.
            short_by: 50_420,
            committed: 0
        })
    );
    // A coinbase output matures at 100 confirmations: height 901 at tip 1000.
    let base = [OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    }];
    w.add(Some(902), &base, &[(1_000_000, s.clone())]);
    assert!(w.build(50_000, TEN).is_err());
    let txid = w.add(Some(901), &base, &[(1_000_000, s)]);
    assert_eq!(
        w.build(50_000, TEN).unwrap().inputs,
        vec![OutPoint { txid, vout: 0 }]
    );
    // Index 0xffffffff alone does not make a coinbase.
    let mut w = World::new(ScriptKind::P2wpkh);
    let s = w.script(E, 0);
    let odd = [OutPoint {
        txid: [1; 32],
        vout: u32::MAX,
    }];
    w.add(Some(1_000), &odd, &[(1_000_000, s)]);
    assert!(w.build(50_000, TEN).is_ok());
}

#[test]
fn coins_of_approvals_in_force_wait_for_the_owner() {
    for (status, held) in [
        (Status::Held, true),
        (Status::Released, true),
        (Status::Voided, false),
        (Status::Mined, false),
        (Status::OnChain, false),
        (Status::Cancelled, false),
    ] {
        let mut w = World::new(ScriptKind::P2wpkh);
        let a = w.coin(E, 0, 100_000);
        w.approve(status, vec![a], vec![]);
        if held {
            assert_eq!(
                w.build(50_000, TEN),
                Err(BuildError::Insufficient {
                    short_by: 50_420,
                    committed: 100_000
                }),
                "{status:?}"
            );
            let mut p = pay(50_000, TEN);
            p.use_committed = true;
            let r = w.checked(w.build_with(&p).unwrap(), 50_000);
            assert_eq!(r.inputs, vec![a]);
        } else {
            assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![a], "{status:?}");
        }
    }
}

#[test]
fn addresses_with_a_promised_coin_come_last() {
    // 0/0 holds a coin of a held payment; using its other coin would leave
    // that one behind an exposed key, although 0/1 can pay.
    let mut w = World::new(ScriptKind::P2wpkh);
    let held = w.coin(E, 0, 1_000_000);
    let beside = w.coin(E, 0, 80_000);
    let free = w.coin(E, 1, 90_000);
    let more = w.coin(E, 2, 60_000);
    w.approve(Status::Held, vec![held], vec![]);
    assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![more]);
    assert_eq!(w.build(70_000, TEN).unwrap().inputs, vec![free]);
    // Two addresses: 0/1 and 0/2, not the larger 0/0 pair.
    let r = w.build(120_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![free, more]));
    // Only when it is needed, and then the warning shows the held coin.
    let r = w.build(200_000, TEN).unwrap();
    assert_eq!(sorted(r.inputs), sorted(vec![beside, free, more]));
    assert_eq!(r.left, 1_000_000);

    // Also when 0/0 could pay alone and the others only together (Codex, #411).
    let mut w = World::new(ScriptKind::P2wpkh);
    let held = w.coin(E, 0, 1_000_000);
    w.coin(E, 0, 150_000);
    let pair = vec![w.coin(E, 1, 80_000), w.coin(E, 2, 80_000)];
    w.approve(Status::Held, vec![held], vec![]);
    let r = w.build(120_000, TEN).unwrap();
    assert_eq!((sorted(r.inputs), r.fee, r.left), (sorted(pair), 2_080, 0));

    // With `use_committed`, no more earlier payments are cancelled than needed.
    let mut w = World::new(ScriptKind::P2wpkh);
    let free = w.coin(E, 0, 60_000);
    let promised = [w.coin(E, 1, 100_000), w.coin(E, 2, 100_000)];
    for c in promised {
        w.approve(Status::Released, vec![c], vec![]);
    }
    let build = |amount| {
        let mut p = pay(amount, TEN);
        p.use_committed = true;
        w.checked(w.build_with(&p).unwrap(), amount).inputs
    };
    assert_eq!(build(50_000), vec![free]);
    let two = build(120_000);
    assert_eq!(two.len(), 2);
    assert!(two.contains(&free));
}

/// Every reason a coin can stay behind a key that is not public yet: the other
/// address pays, although it has the larger total. If the key is public, its
/// address pays, because that exposes nothing new. Each case also shows that
/// the leftover warning counts that coin.
#[test]
fn an_address_where_any_coin_stays_comes_last() {
    let null = OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    };
    let big = 312_500_000;
    type Setup = fn(&mut World, OutPoint, u64);
    let cases: [(&str, bool, Setup); 4] = [
        ("immature reward", false, |w, null, big| {
            let s = w.script(E, 0);
            w.add(Some(950), &[null], &[(big, s)]);
        }),
        ("unconfirmed", false, |w, _, big| {
            let s = w.script(E, 0);
            w.add(None, &[], &[(big, s)]);
        }),
        ("earlier payment", false, |w, _, big| {
            let held = w.coin(E, 0, big);
            w.approve(Status::Held, vec![held], vec![]);
        }),
        // Two listed transactions compete for a coin; the first also spends
        // the big one, which comes back if the second confirms. That spend has
        // shown the key.
        ("replaced spend", true, |w, _, big| {
            let contested = w.coin(E, 5, 10_000);
            let coin = w.coin(E, 0, big);
            w.add(None, &[contested, coin], &[(1, payee())]);
            w.add(None, &[contested], &[(1, payee())]);
        }),
    ];
    for (name, public, setup) in cases {
        let mut w = World::new(ScriptKind::P2wpkh);
        let beside = w.coin(E, 0, 80_000);
        setup(&mut w, null, big);
        let r = w.build(50_000, TEN).unwrap();
        assert_eq!((r.inputs, r.left), (vec![beside], big.into()), "{name}");
        let other = w.coin(E, 1, 90_000);
        let r = w.build(50_000, TEN).unwrap();
        let expected = if public {
            (vec![beside], big.into())
        } else {
            (vec![other], 0)
        };
        assert_eq!((r.inputs, r.left), expected, "{name}");
    }

    // P2TR keys are always public: one input pays, not two.
    let mut w = World::new(ScriptKind::P2tr);
    let beside = w.coin(E, 0, 80_000);
    let s = w.script(E, 0);
    w.add(None, &[], &[(big, s)]);
    w.coin(E, 1, 40_000);
    w.coin(E, 2, 41_000);
    let r = w.build(50_000, TEN).unwrap();
    assert_eq!((r.inputs, r.left), (vec![beside], big.into()));

    // A coin not worth its input costs does not count.
    let mut w = World::new(ScriptKind::P2wpkh);
    let beside = w.coin(E, 0, 80_000);
    w.coin(E, 0, 677);
    w.coin(E, 1, 90_000);
    assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![beside]);
}

#[test]
fn leaving_a_coin_goes_before_cancelling_a_payment() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let beside = w.coin(E, 0, 30_000);
    let null = OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    };
    let s = w.script(E, 0);
    w.add(Some(950), &[null], &[(1_000_000, s)]);
    let promised = [w.coin(E, 1, 100_000), w.coin(E, 2, 100_000)];
    for c in promised {
        w.approve(Status::Released, vec![c], vec![]);
    }
    let mut p = pay(120_000, TEN);
    p.use_committed = true;
    // One earlier payment is cancelled, not both.
    let r = w.checked(w.build_with(&p).unwrap(), 120_000);
    assert_eq!((r.inputs.len(), r.left), (2, 1_000_000));
    assert!(r.inputs.contains(&beside));
    // An address of both kinds is no better than one that only cancels.
    let s = w.script(E, 1);
    w.add(None, &[], &[(2_000_000, s)]);
    // 0/0 now needs two inputs, so only the ranking puts it before 0/1 and 0/2.
    let second = w.coin(E, 0, 1_000);
    p.amount = 20_000;
    let r = w.checked(w.build_with(&p).unwrap(), 20_000);
    assert_eq!(sorted(r.inputs), sorted(vec![beside, second]));
}

#[test]
fn an_address_that_turns_out_not_to_be_needed_is_dropped() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let free = w.coin(E, 0, 40_000);
    w.coin(E, 1, 3_000);
    let null = OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    };
    let s = w.script(E, 1);
    w.add(Some(950), &[null], &[(100_000_000, s)]);
    let promised = w.coin(E, 2, 45_000);
    w.approve(Status::Released, vec![promised], vec![]);
    let mut p = pay(60_000, TEN);
    assert!(w.build_with(&p).is_err());
    p.use_committed = true;
    // 40,000 and 45,000 are enough; 0/1 would leave its reward behind.
    let r = w.checked(w.build_with(&p).unwrap(), 60_000);
    assert_eq!(sorted(r.inputs), sorted(vec![free, promised]));
    assert_eq!((r.fee, r.left), (2_080, 0));
}

#[test]
fn the_signer_can_receive_the_payment() {
    let build = |w: &World, amount, max_signer_bytes| {
        let mut p = pay(amount, TEN);
        p.max_signer_bytes = max_signer_bytes;
        w.build_with(&p).map(|b| w.checked(b, amount))
    };
    for kind in [ScriptKind::P2wpkh, ScriptKind::P2tr] {
        let mut w = World::new(kind);
        // Two coins paid by batches of 1,000 outputs, 31 bytes each, and a
        // small one of their own.
        for value in [100_000, 90_000] {
            let mut pays = vec![(value, w.script(E, 0))];
            pays.resize(1_000, (1_000, payee()));
            w.add(Some(900), &[], &pays);
        }
        let small = w.coin(E, 0, 80_000);
        let all = build(&w, 60_000, u64::MAX).unwrap();
        assert_eq!((all.inputs.len(), all.left), (3, 0));
        if kind == ScriptKind::P2tr {
            // No previous transactions are sent, so batches do not matter.
            assert!(all.relay_len < 1_000);
            // 300 bytes and 200 an input.
            assert_eq!(build(&w, 60_000, 900).unwrap().inputs.len(), 3);
            assert_eq!(build(&w, 60_000, 899).unwrap().inputs.len(), 2);
            assert_eq!(build(&w, 60_000, 499), Err(BuildError::OverFeeOrSizeLimit));
            continue;
        }
        assert!(all.relay_len > 62_000);
        // One batch fits beside the small coin; the other stays, with a warning.
        let r = build(&w, 60_000, 40_000).unwrap();
        assert!(r.relay_len <= 40_000);
        assert_eq!((r.inputs.len(), r.left), (2, 90_000));
        // Neither batch fits: the largest coins are passed over.
        let r = build(&w, 60_000, 2_000).unwrap();
        assert_eq!((r.inputs, r.left), (vec![small], 190_000));
        assert_eq!(
            build(&w, 90_000, 2_000),
            Err(BuildError::OverFeeOrSizeLimit)
        );
    }
}

#[test]
fn input_count_length_changes_at_253() {
    // 4·(4 + c + 1 + 31 + 31 + 4) + 2 + 271·n, with c = 1 up to 252 inputs
    // and 3 from 253: 68,582 / 4 = 17,146 at 252, 68,861 / 4 = 17,216 at 253.
    for (n, fee) in [(252, 17_146), (253, 17_216)] {
        let mut w = World::new(ScriptKind::P2wpkh);
        let s = w.script(E, 0);
        w.add(Some(900), &[], &vec![(1_000, s); n]);
        let r = w.build(100_000, 1_000).unwrap();
        assert_eq!((r.inputs.len(), r.fee), (n, fee));
    }
}

#[test]
fn change_goes_to_the_lowest_fresh_internal_address() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.coin(E, 0, 100_000);
    w.coin(I, 0, 700); // used, confirmed
    let s1 = w.script(I, 1);
    w.add(None, &[], &[(5_000, s1)]); // paid, unconfirmed
    let s2 = w.script(I, 2);
    w.approve(Status::Released, vec![], vec![s2]); // reserved
    let s3 = w.script(I, 3);
    w.approve(Status::Voided, vec![], vec![s3.clone()]); // released again
    let change = |w: &World| w.build(50_000, TEN).unwrap().change.unwrap().1;
    assert_eq!(change(&w), s3);

    // A mined approval keeps its reservation; a payee's address is not change.
    let mut other = World::new(ScriptKind::P2wpkh);
    other.coin(E, 0, 100_000);
    let (s0, s1) = (other.script(I, 0), other.script(I, 1));
    other.approve(Status::Mined, vec![], vec![s0]);
    other.state.payees[0].addresses.push(PayeeAddress {
        script: s1,
        added_at: NOW - 30 * DAY,
        method: Method::Scanned,
    });
    assert_eq!(change(&other), other.script(I, 2));

    // The window ends at H + window: with H = 0 and a window of 2, 1/2 is last.
    w.state.window.internal = 2;
    assert_eq!(w.build(50_000, TEN), Err(BuildError::NoFreshChange));
    // Also when the account table was derived for a wider window.
    let snap = w.snapshot();
    let mut wide = w.account(&snap);
    wide.keys = keys(w.kind).to_vec();
    assert_eq!(
        build_payment(&snap, &wide, &w.state, NOW, &pay(50_000, TEN), &[]),
        Err(BuildError::NoFreshChange)
    );
    w.state.window.internal = 3;
    assert_eq!(change(&w), s3);
}

#[test]
fn requests_that_cannot_be_paid_are_refused() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.coin(E, 0, 100_000);
    assert_eq!(
        w.build(293, TEN),
        Err(BuildError::AmountBelowDust { minimum: 294 })
    );
    assert!(w.build(294, TEN).is_ok());
    assert_eq!(w.build(50_000, 0), Err(BuildError::NoFeeRate));
    assert_eq!(
        w.build(50_000, 50_001),
        Err(BuildError::FeeRateOverCap { cap: 50 })
    );
    assert!(w.build(50_000, 50_000).is_ok());
    let mut p = pay(50_000, TEN);
    p.script = vec![0x6a, 0x01, 0x00];
    assert_eq!(w.build_with(&p), Err(BuildError::UnsupportedPayee));
    assert!(matches!(
        w.build(u64::MAX, TEN),
        Err(BuildError::Insufficient { .. })
    ));
    // A pending loosening of the cap does not count before it takes effect.
    w.state
        .pending
        .push((NOW - 3600 + 1, aegis_check::state::Setting::FeeRateCap(60)));
    assert!(w.build(50_000, 50_001).is_err());
    w.state.pending[0].0 = NOW - 3600; // the tip's median time past
    assert!(w.build(50_000, 50_001).is_ok());
    let snap = w.snapshot();
    let mut account = w.account(&snap);
    account.kind = ScriptKind::P2pkh;
    assert_eq!(
        build_payment(&snap, &account, &w.state, NOW, &pay(50_000, TEN), &[]),
        Err(BuildError::UnsupportedAccount)
    );
}

#[test]
fn transaction_fields() {
    let mut w = World::new(ScriptKind::P2wpkh);
    for _ in 0..8 {
        w.coin(E, 0, 10_000);
    }
    for (allow_rbf, sequence) in [(true, 0xffff_fffd), (false, 0xffff_fffe)] {
        w.state.rules.allow_rbf = allow_rbf;
        // `checked` also sees that the no-RBF rule accepts the second one.
        let p = psbt(&w.build(30_000, TEN).unwrap().bytes);
        assert_eq!((p.tx_version, p.locktime), (2, 0));
        assert!(p.inputs.iter().all(|i| i.sequence == sequence));
        // BIP 69: txids as displayed, ascending; outputs by value.
        let ids: Vec<Vec<u8>> = p
            .inputs
            .iter()
            .map(|i| i.prevout.txid.iter().rev().copied().collect())
            .collect();
        assert!(ids.windows(2).all(|x| x[0] < x[1]));
        assert!(p.outputs[0].txout.value < p.outputs[1].txout.value);
    }
}

/// Many wallets of every shape: each payment built MATCHes, pays the chosen
/// rate by the checker's own size, and leaves a worthwhile coin behind only
/// when adding it would break the fee cap.
#[test]
fn generated_wallets_match_and_leave_nothing_worthwhile() {
    let mut seed: u64 = 7;
    let mut rnd = |n: u64| {
        // Knuth's MMIX constants; only variety matters here.
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let (mut built, mut capped) = (0, 0);
    for round in 0..700 {
        let kind = [ScriptKind::P2wpkh, ScriptKind::P2tr][round % 2];
        let mut w = World::new(kind);
        for _ in 0..1 + rnd(14) {
            let chain = [E, I][rnd(2) as usize];
            let value = [500, 3_000, 40_000, 900_000][rnd(4) as usize] + rnd(500);
            w.coin(chain, rnd(4) as u32, value);
        }
        w.state.rules.fee_cap = [2_500, 20_000][rnd(2) as usize];
        let rate = 1 + rnd(50_000);
        let size = [5_000, 100_000, 1_500_000][rnd(3) as usize];
        let amount = 294 + rnd(size);
        let Ok(r) = w.build(amount, rate) else {
            continue;
        };
        built += 1;
        let at_rate = (rate * r.nominal_vsize).div_ceil(1000);
        match r.change {
            Some(_) => assert_eq!(r.fee, at_rate),
            None => assert!(r.fee >= at_rate),
        }
        let input = if kind == ScriptKind::P2tr { 230 } else { 271 };
        let spent: Vec<_> = w
            .txs
            .iter()
            .filter(|t| r.inputs.iter().any(|o| o.txid == t.txid))
            .map(|t| t.tx.outputs[0].script.clone())
            .collect();
        let left_worthwhile = w.txs.iter().any(|t| {
            let o = &t.tx.outputs[0];
            spent.contains(&o.script)
                && !r.inputs.iter().any(|i| i.txid == t.txid)
                && o.value * 4_000 > rate * input
        });
        if left_worthwhile {
            capped += 1;
            // One more input, and change if there was none, breaks the cap.
            assert!(at_rate + (rate * (input / 4 + 45)) / 1000 > w.state.rules.fee_cap);
        }
    }
    // The run must reach both cases to mean anything.
    assert!(built > 100 && capped > 5, "{built} built, {capped} capped");
}

#[test]
fn the_smallest_single_coin_wins_whatever_the_script_order() {
    for order in [[90_000, 80_000], [80_000, 90_000]] {
        let mut w = World::new(ScriptKind::P2wpkh);
        let coins = [w.coin(E, 0, order[0]), w.coin(E, 1, order[1])];
        let smallest = coins[usize::from(order[1] < order[0])];
        assert_eq!(w.build(50_000, TEN).unwrap().inputs, vec![smallest]);
    }
}

/// §11 phase 2c: the checker refuses a builder that misbehaves.
#[test]
fn a_misbehaving_builder_is_refused() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.coin(E, 0, 100_000);
    let r = w.build(50_000, TEN).unwrap();
    let good = unsigned_tx(&psbt(&r.bytes));
    let change = good
        .outputs
        .iter()
        .position(|o| o.script != payee())
        .unwrap();
    let decide = |edit: &dyn Fn(&mut Tx)| {
        let mut tx = good.clone();
        edit(&mut tx);
        let n = tx.outputs.len();
        let bytes = write_psbt_v0(&tx, &[Vec::new()], &vec![Vec::new(); n]);
        check_bytes(&w.context(&bytes, 50_000), &bytes).0
    };
    assert_eq!(decide(&|_| ()), Decision::Matched);
    let far = enrollment(w.kind).derive(I, 999_999).unwrap().script;
    let receive = w.script(E, 7);
    let foreign = from_hex("00141111111111111111111111111111111111111111").unwrap();
    for script in [receive, far, foreign] {
        assert_eq!(
            decide(&|t| t.outputs[change].script = script.clone()),
            Decision::Reject
        );
    }
    // A satoshi moved from the change to the payee, or most of it to the fee.
    assert_eq!(
        decide(&|t| {
            t.outputs[change].value -= 1;
            t.outputs[1 - change].value += 1;
        }),
        Decision::Reject
    );
    assert_eq!(
        decide(&|t| t.outputs[change].value = 1_000),
        Decision::Reject
    );
    assert_eq!(
        decide(&|t| {
            t.outputs.remove(change);
        }),
        Decision::Reject
    );
}

#[test]
fn cancelling_does_not_also_leave_a_coin_needlessly() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let null = OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    };
    let s = w.script(E, 0);
    w.add(Some(950), &[null], &[(100_000_000, s)]);
    let promised = [w.coin(E, 0, 80_000), w.coin(E, 1, 90_000)];
    for c in promised {
        w.approve(Status::Released, vec![c], vec![]);
    }
    let mut p = pay(50_000, TEN);
    p.use_committed = true;
    // Either coin cancels one payment; only 0/0 would leave its reward behind.
    let r = w.checked(w.build_with(&p).unwrap(), 50_000);
    assert_eq!((r.inputs, r.left), (vec![promised[1]], 0));
}

#[test]
fn a_public_key_does_not_excuse_cancelling_a_payment() {
    let mut w = World::new(ScriptKind::P2wpkh);
    let old = w.coin(E, 0, 5_000);
    w.add(Some(950), &[old], &[(4_000, payee())]);
    let promised = w.coin(E, 0, 80_000);
    w.approve(Status::Released, vec![promised], vec![]);
    let free = w.coin(E, 1, 90_000);
    let mut p = pay(50_000, TEN);
    p.use_committed = true;
    // 0/0 has the smaller total and a public key, but would cancel a payment.
    let r = w.checked(w.build_with(&p).unwrap(), 50_000);
    assert_eq!(r.inputs, vec![free]);
}

#[test]
fn a_public_key_excuses_the_coin_left_beside_a_cancelled_payment() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    let null = OutPoint {
        txid: [0; 32],
        vout: u32::MAX,
    };
    let s = w.script(E, 0);
    w.add(Some(950), &[null], &[(100_000_000, s)]);
    let promised = [w.coin(E, 0, 80_000), w.coin(E, 1, 90_000)];
    for c in promised {
        w.approve(Status::Released, vec![c], vec![]);
    }
    let mut p = pay(50_000, TEN);
    p.use_committed = true;
    // Each cancels one payment. The reward stays behind a key that is public
    // already, while 0/1 would expose a new one.
    let r = w.checked(w.build_with(&p).unwrap(), 50_000);
    assert_eq!(r.inputs, vec![promised[0]]);
}

/// Only for tests that need `State::confirm` or `State::give_out`.
struct Nowhere;

impl Store for Nowhere {
    type Error = ();
    fn commit(&mut self, _: &State) -> Result<(), ()> {
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
struct Moved {
    inputs: Vec<OutPoint>,
    fee: u64,
    value: u64,
    to: Vec<u8>,
    left: Amount,
}

impl World {
    /// Make the key of `c/i` public: a coin on it that a confirmed transaction
    /// has already spent.
    fn expose(&mut self, c: Chain, i: u32) {
        let spent = self.coin(c, i, 5_000);
        self.add(Some(901), &[spent], &[(4_000, payee())]);
    }

    fn move_with(&self, recorded: &[Vec<u8>], m: &Move) -> Result<Vec<u8>, MoveError> {
        let snap = self.snapshot();
        build_move(&snap, &self.account(&snap), &self.state, recorded, NOW, m)
    }

    fn external(&self) -> External {
        let snap = self.snapshot();
        External {
            now: NOW,
            account: self.account(&snap),
            chain: snap.chain_state(self.state.window, Vec::new()),
            intended: None,
        }
    }

    /// Build a move and check it with the unchanged checker: MATCH with no
    /// intended payment, one output, and Relay can rebuild it for the signer.
    fn moved(&self, m: &Move) -> Result<Moved, MoveError> {
        let bytes = self.move_with(&[], m)?;
        let snap = self.snapshot();
        let p = psbt(&bytes);
        let ctx = self.state.context(self.external(), &p);
        assert_eq!(check_bytes(&ctx, &bytes), (Decision::Matched, vec![]));
        let relay = rebuild_bytes(&ctx, &bytes, &snap.prev_txs()).expect("Relay rebuild");
        assert!(relay.len() as u64 <= m.max_signer_bytes);
        let funds = funding_outputs(&ctx, &p).unwrap();
        assert!(funds.iter().all(|f| f.script == m.script));
        let spends = p.inputs.iter().zip(&funds);
        let left = coins_left_behind(&snap, spends.map(|(i, f)| (i.prevout, f.script.as_slice())));
        let total: u64 = funds.iter().map(|f| f.value).sum();
        let [out] = &p.outputs[..] else {
            panic!("a move has one output");
        };
        Ok(Moved {
            inputs: p.inputs.iter().map(|i| i.prevout).collect(),
            fee: total - out.txout.value,
            value: out.txout.value,
            to: out.txout.script.clone(),
            left: left.iter().map(|l| l.amount).sum(),
        })
    }

    fn mv(&self, c: Chain, i: u32) -> Move {
        Move {
            script: self.script(c, i),
            sat_per_kvb: TEN,
            use_committed: false,
            max_signer_bytes: 4 * 1024 * 1024,
        }
    }
}

const NOTHING: MoveError = MoveError::NothingWorthMoving { committed: 0 };

#[test]
fn a_move_empties_one_exposed_address() {
    // An input costs 677.5 sats, so 678 is worth moving and 677 is not.
    for (c, i) in [(E, 0), (I, 3)] {
        let mut w = World::new(ScriptKind::P2wpkh);
        w.expose(c, i);
        let (a, b) = (w.coin(c, i, 30_000), w.coin(c, i, 678));
        w.coin(c, i, 677);
        w.coin(E, 1, 80_000); // another address, key not public
        w.expose(E, 2);
        w.coin(E, 2, 90_000); // another exposed address
        let s = w.script(c, i);
        w.add(None, &[], &[(7_000, s.clone())]); // unconfirmed
        let pending = w.coin(c, i, 60_000);
        w.add(None, &[pending], &[(59_000, payee())]); // already being spent
                                                       // A coinbase output with 99 confirmations is one short.
        let base = OutPoint {
            txid: [0; 32],
            vout: u32::MAX,
        };
        w.add(Some(TIP - 98), &[base], &[(9_000, s)]);
        let m = w.moved(&w.mv(c, i)).unwrap();
        assert_eq!(m.inputs.len(), 2);
        assert_eq!(sorted(m.inputs), sorted(vec![a, b]));
        // 708 weight units, 177 vB.
        assert_eq!((m.fee, m.value), (1_770, 28_908));
        // 0/0 to 0/2 are used in the first wallet, 0/1 and 0/2 in the second.
        let fresh = if c == E { 3 } else { 0 };
        assert_eq!(m.to, w.script(E, fresh));
        assert_eq!(m.left, 677 + 7_000 + 9_000);
    }
}

#[test]
fn a_move_goes_to_an_address_nobody_was_given() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    w.coin(E, 0, 50_000);
    let s = |i| keys(ScriptKind::P2wpkh)[i as usize].script.clone();
    assert_eq!(s(4), w.script(E, 4));
    w.add(None, &[], &[(5_000, s(1))]); // paid, unconfirmed
    w.approve(Status::Released, vec![], vec![s(2)]); // reserved
    w.approve(Status::Voided, vec![], vec![s(5)]); // released again
    w.state.given_out = vec![s(3)];
    w.state.payees[0].addresses.push(PayeeAddress {
        script: s(4),
        added_at: NOW - 30 * DAY,
        method: Method::Scanned,
    });
    let to = |w: &World| w.moved(&w.mv(E, 0)).map(|m| m.to);
    assert_eq!(to(&w), Ok(s(5)));

    // Never past 20 after the highest used index, 0/0, whatever the window;
    // and never an address given out before, unlike the Receive screen.
    w.state.window.external = 30;
    w.state.given_out = (3..20).map(s).collect();
    assert_eq!(to(&w), Ok(s(20)));
    w.state.given_out.push(s(20));
    assert_eq!(to(&w), Err(MoveError::NoFreshReceive));
    // A narrower window ends sooner.
    w.state.given_out = vec![s(3)];
    w.state.window.external = 4;
    assert_eq!(to(&w), Err(MoveError::NoFreshReceive));
    w.state.window.external = 5;
    assert_eq!(to(&w), Ok(s(5)));
}

#[test]
fn a_move_never_goes_to_a_key_recorded_as_public() {
    // 0/1's payment was spent while unconfirmed, so its key is public. The
    // payer then replaced it, and the server lists neither transaction.
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    w.coin(E, 0, 50_000);
    let recorded = [w.script(E, 1)];
    let p = psbt(&w.move_with(&recorded, &w.mv(E, 0)).unwrap());
    assert_eq!(p.outputs[0].txout.script, w.script(E, 2));
}

#[test]
fn no_coin_goes_to_a_key_seen_in_an_input() {
    // 0/0, 0/1 and 1/0 were spent together, but the server lists no payment to
    // 0/1 or 1/0.
    let mut w = World::new(ScriptKind::P2wpkh);
    let known = w.coin(E, 0, 5_000);
    let left_out = |vout| OutPoint {
        txid: [0xcc; 32],
        vout,
    };
    let spends = [known, left_out(0), left_out(1)];
    w.add(Some(901), &spends, &[(4_000, payee())]);
    let key = |i: usize| {
        let (c, index) = [(E, 0), (E, 1), (I, 0)][i];
        let of = |k: &&DerivedKey| k.chain == c && k.index == index;
        let k = keys(ScriptKind::P2wpkh).iter().find(of).unwrap();
        k.origin.key.clone()
    };
    let tx = &mut w.txs.last_mut().unwrap().tx;
    for (i, input) in tx.inputs.iter_mut().enumerate() {
        input.witness = vec![vec![1; 71], key(i)];
    }
    w.coin(E, 0, 50_000);
    assert_eq!(w.moved(&w.mv(E, 0)).unwrap().to, w.script(E, 2));
    let change = w.build(20_000, TEN).unwrap().change.unwrap().1;
    assert_eq!(change, w.script(I, 1));
}

#[test]
fn a_move_follows_the_rbf_rule() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    w.coin(E, 0, 50_000);
    w.state.rules.allow_rbf = false;
    // `moved` asserts MATCH; signalling replacement would be HOLD.
    assert!(w.moved(&w.mv(E, 0)).is_ok());
}

#[test]
fn a_confirmed_move_needs_no_hold_and_reserves_its_address() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    let coin = w.coin(E, 0, 50_000);
    // Self transfers count against no cap (§5.2).
    w.state.rules.payment_cap = 1;
    w.state.rules.day_cap = 1;
    w.state.rules.month_cap = 1;
    let m = w.moved(&w.mv(E, 0)).unwrap();
    let p = psbt(&w.move_with(&[], &w.mv(E, 0)).unwrap());
    w.state
        .confirm(&mut Nowhere, w.external(), &p)
        .expect("confirmed");
    let a = &w.state.approvals[0];
    assert_eq!((a.debit, a.hold.is_some()), (0, false));
    assert_eq!(a.reserved, vec![m.to.clone()]);
    // The Receive screen now passes over it.
    let snap = w.snapshot();
    let account = w.account(&snap);
    let clocks = Clocks::new(NOW, snap.mtp);
    let mut state = w.state.clone();
    let r = state.give_out(&mut Nowhere, &account, &[], clocks).unwrap();
    assert_ne!(r.script, m.to);
    // The coin belongs to the first move until the owner says otherwise.
    let committed = MoveError::NothingWorthMoving { committed: 50_000 };
    assert_eq!(w.moved(&w.mv(E, 0)), Err(committed));
    let mut again = w.mv(E, 0);
    again.use_committed = true;
    again.sat_per_kvb = 2 * TEN;
    let second = w.moved(&again).unwrap();
    assert_eq!((second.inputs, second.fee), (vec![coin], 2_200));
    assert_ne!(second.to, m.to);
}

#[test]
fn a_move_leaves_the_coins_of_other_approvals() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    let (a, b) = (w.coin(E, 0, 30_000), w.coin(E, 0, 40_000));
    let other = w.coin(E, 1, 70_000);
    w.approve(Status::Released, vec![b, other], vec![]);
    let m = w.moved(&w.mv(E, 0)).unwrap();
    assert_eq!((m.inputs, m.left), (vec![a], 40_000));
    let mut all = w.mv(E, 0);
    all.use_committed = true;
    assert_eq!(sorted(w.moved(&all).unwrap().inputs), sorted(vec![a, b]));
    // Only what is held back on this address is reported.
    w.state.approvals[0].inputs.push(a);
    let committed = MoveError::NothingWorthMoving { committed: 70_000 };
    assert_eq!(w.moved(&w.mv(E, 0)), Err(committed));
}

#[test]
fn a_move_stays_within_the_limits() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    let small = w.coin(E, 0, 10_000);
    let large = w.coin(E, 0, 30_000);
    let middle = w.coin(E, 0, 20_000);
    // Fees for one, two and three inputs: 1,100, 1,770 and 2,450.
    w.state.rules.fee_cap = 2_450;
    assert_eq!(w.moved(&w.mv(E, 0)).unwrap().inputs.len(), 3);
    w.state.rules.fee_cap = 2_449;
    let m = w.moved(&w.mv(E, 0)).unwrap();
    assert_eq!((m.fee, m.left), (1_770, 10_000));
    assert_eq!(sorted(m.inputs), sorted(vec![large, middle]));
    w.state.rules.fee_cap = 1_100;
    assert_eq!(w.moved(&w.mv(E, 0)).unwrap().inputs, vec![large]);
    w.state.rules.fee_cap = 1_099;
    assert_eq!(w.moved(&w.mv(E, 0)), Err(MoveError::OverFeeOrSizeLimit));

    // The largest coin came in a transaction too large for the signer.
    w.state.rules.fee_cap = 20_000;
    let mut pays = vec![(50_000, w.script(E, 0))];
    pays.extend((0..400).map(|_| (1_000, payee())));
    w.add(Some(900), &[], &pays);
    let mut m = w.mv(E, 0);
    assert_eq!(w.moved(&m).unwrap().inputs.len(), 4);
    m.max_signer_bytes = 5_000;
    let got = w.moved(&m).unwrap();
    assert_eq!(sorted(got.inputs), sorted(vec![small, middle, large]));
    assert_eq!(got.left, 50_000);
}

#[test]
fn moves_that_make_no_sense_are_refused() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.coin(E, 0, 50_000);
    let m = w.mv(E, 0);
    // The key is not public: a move would be what exposes it.
    assert_eq!(w.moved(&m), Err(MoveError::KeyNotPublic));
    // The phone's own record is enough, after the server stops listing a spend.
    assert!(w.move_with(std::slice::from_ref(&m.script), &m).is_ok());
    // An address of someone else, public or not.
    let mut foreign = m.clone();
    foreign.script = payee();
    assert_eq!(w.moved(&foreign), Err(MoveError::KeyNotPublic));
    w.add(Some(900), &[], &[(50_000, payee())]);
    assert_eq!(w.move_with(&[payee()], &foreign), Err(NOTHING));

    w.expose(E, 1);
    let mut m = w.mv(E, 1);
    assert_eq!(w.moved(&m), Err(NOTHING));
    // One input costs 1,100 sats, and the dust limit is 294.
    w.coin(E, 1, 1_393);
    assert_eq!(w.moved(&m), Err(NOTHING));
    let mut enough = World::new(ScriptKind::P2wpkh);
    enough.expose(E, 1);
    enough.coin(E, 1, 1_394);
    assert_eq!(enough.moved(&m).unwrap().value, 294);

    m.sat_per_kvb = 0;
    assert_eq!(w.moved(&m), Err(MoveError::NoFeeRate));
    m.sat_per_kvb = 50_001;
    assert_eq!(w.moved(&m), Err(MoveError::FeeRateOverCap { cap: 50 }));
    w.coin(E, 1, 90_000);
    m.sat_per_kvb = 50_000;
    assert_eq!(w.moved(&m).unwrap().inputs.len(), 1);

    let mut tr = World::new(ScriptKind::P2tr);
    tr.expose(E, 0);
    tr.coin(E, 0, 50_000);
    assert_eq!(tr.moved(&tr.mv(E, 0)), Err(MoveError::UnsupportedAccount));
}

/// Many wallets: every move built MATCHes, spends exactly the coins of the
/// address that a plain filter finds, and pays the chosen rate.
#[test]
fn generated_moves_match_and_take_every_worthwhile_coin() {
    let mut seed: u64 = 11;
    let mut rnd = |n: u64| {
        // Knuth's MMIX constants; only variety matters here.
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let (mut built, mut limited) = (0, 0);
    for _ in 0..300 {
        let mut w = World::new(ScriptKind::P2wpkh);
        w.expose(E, 0);
        for _ in 0..1 + rnd(14) {
            let value = [500, 3_000, 40_000, 900_000][rnd(4) as usize] + rnd(500);
            w.coin([E, I][rnd(2) as usize], rnd(2) as u32, value);
        }
        w.state.rules.fee_cap = [2_500, 20_000][rnd(2) as usize];
        let mut m = w.mv(E, 0);
        m.sat_per_kvb = 1 + rnd(50_000);
        let rate = m.sat_per_kvb;
        // Nominal weights as at the top of this file, for up to 252 inputs.
        let fee = |n: u64| (rate * (166 + 271 * n).div_ceil(4)).div_ceil(1_000);
        let mut values: Vec<u64> = w.txs[2..]
            .iter()
            .map(|t| &t.tx.outputs[0])
            .filter(|o| o.script == m.script && o.value * 4_000 > rate * 271)
            .map(|o| o.value)
            .collect();
        let all = values.len();
        values.sort_by(|a, b| b.cmp(a));
        while !values.is_empty() && fee(values.len() as u64) > w.state.rules.fee_cap {
            values.pop();
        }
        let total: u64 = values.iter().sum();
        let want = match (all, values.len() as u64) {
            (0, _) => Err(NOTHING),
            (_, 0) => Err(MoveError::OverFeeOrSizeLimit),
            (_, n) if total < fee(n) + 294 => Err(NOTHING),
            (_, n) => Ok((n as usize, fee(n), total - fee(n))),
        };
        limited += usize::from(values.len() < all);
        let got = w.moved(&m).map(|r| (r.inputs.len(), r.fee, r.value));
        assert_eq!(got, want);
        built += usize::from(got.is_ok());
    }
    // The run must reach both cases to mean anything.
    assert!(
        built > 100 && limited > 20,
        "{built} built, {limited} limited"
    );
}

/// The checker refuses a move that was changed after it was built.
#[test]
fn a_misbehaving_move_is_refused() {
    let mut w = World::new(ScriptKind::P2wpkh);
    w.expose(E, 0);
    w.coin(E, 0, 100_000);
    w.coin(E, 5, 10_000);
    let good = unsigned_tx(&psbt(&w.move_with(&[], &w.mv(E, 0)).unwrap()));
    let decide = |script: Vec<u8>, value: u64| {
        let mut tx = good.clone();
        tx.outputs[0] = TxOut { value, script };
        let bytes = write_psbt_v0(&tx, &[Vec::new()], &[Vec::new()]);
        let ctx = w.state.context(w.external(), &psbt(&bytes));
        check_bytes(&ctx, &bytes).0
    };
    let TxOut { value, script } = good.outputs[0].clone();
    assert_eq!(decide(script.clone(), value), Decision::Matched);
    let far = enrollment(w.kind).derive(E, 999_999).unwrap().script;
    let foreign = from_hex("00141111111111111111111111111111111111111111").unwrap();
    // Its own address, a used one, one out of reach and someone else's.
    for bad in [w.script(E, 0), w.script(E, 5), far, foreign] {
        assert_eq!(decide(bad, value), Decision::Reject);
    }
    // 110 vB at the cap of 50 sat/vB.
    assert_eq!(decide(script.clone(), 100_000 - 5_500), Decision::Matched);
    assert_eq!(decide(script, 100_000 - 5_501), Decision::Reject);
}
