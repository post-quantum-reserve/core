//! Position, per-payee cap total and cooling-off end-time tests for
//! `located_findings`, `payee_totals` and `cooling_off_ends` (#437).
//!
//! Every expected position, dust floor, rolling-window total and cooling-off
//! timestamp is derived by hand from `aegis/phone-verifier.md`,
//! `lean/aegis-checker/AegisChecker/RulesSpec.lean` and Bitcoin Core's default
//! 3 sat/vB dust relay fee, never from this crate's own output.

mod support;

work_harness::count_allocations!();

use aegis_check::rules::*;
use support::lean_vectors;

const OWNER_FP: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];

fn p2wpkh_script(tag: u8, idx: u32) -> Bytes {
    let mut s = vec![0x00, 0x14, tag];
    s.extend([tag; 15]);
    s.extend(idx.to_be_bytes());
    assert_eq!(s.len(), 22);
    s
}

fn derived_key(chain: Chain, index: u32) -> DerivedKey {
    let branch = match chain {
        Chain::External => 0,
        Chain::Internal => 1,
    };
    let tag = match chain {
        Chain::External => 0x10,
        Chain::Internal => 0x20,
    };
    let mut key = vec![0x02, tag];
    key.extend([0x33; 27]);
    key.extend(index.to_be_bytes());
    assert_eq!(key.len(), 33);
    DerivedKey {
        chain,
        index,
        script: p2wpkh_script(tag, index),
        origin: KeyOrigin {
            key,
            fingerprint: OWNER_FP,
            // BIP 84 mainnet path m/84'/0'/0'/<branch>/<index>:
            // 84' = 0x8000_0054, 0' = 0x8000_0000.
            path: vec![0x8000_0054, 0x8000_0000, 0x8000_0000, branch, index],
        },
    }
}

/// Baseline P2WPKH context with two external keys (0, 1) and two internal keys
/// (0, 1), synced at `now = mtp = 2_000_000`, and generous wallet caps so each
/// test isolates the single rule under check.
fn base_context(payees: Vec<Payee>) -> Context {
    let ext0 = derived_key(Chain::External, 0);
    let ext1 = derived_key(Chain::External, 1);
    let int0 = derived_key(Chain::Internal, 0);
    let int1 = derived_key(Chain::Internal, 1);
    let prev_out = TxOut {
        value: 100_000,
        script: ext0.script.clone(),
    };
    Context {
        now: 2_000_000,
        account: Account {
            kind: ScriptKind::P2wpkh,
            fingerprint: OWNER_FP,
            keys: vec![ext0, ext1, int0, int1],
            highest_used: PerChain {
                external: Some(0),
                internal: None,
            },
            window: PerChain {
                external: 20,
                internal: 20,
            },
        },
        payees,
        rules: Rules {
            fee_rate_cap: 20,
            fee_cap: 50_000,
            payment_cap: 500_000,
            day_cap: 500_000,
            month_cap: 500_000,
            allow_rbf: true,
        },
        history: Vec::new(),
        chain: ChainState {
            tip: 850_000,
            synced_at: 2_000_000,
            utxos: vec![(
                OutPoint {
                    txid: [0x11; 32],
                    vout: 0,
                },
                prev_out,
            )],
            used: Vec::new(),
            reserved: Vec::new(),
            confirmations: Vec::new(),
            mtp: 2_000_000,
        },
        intended: None,
        hold: None,
    }
}

fn enrolled_payee(name: &str, script: Bytes) -> Payee {
    Payee {
        name: name.to_string(),
        scripts: vec![script],
        // Enrolled at 1_000_000 with 86_400 s cooling-off: ends at 1_086_400,
        // well before `now = mtp = 2_000_000`.
        enrolled_at: 1_000_000,
        cooling_off: 86_400,
        cap: None,
        day_cap: None,
        month_cap: None,
    }
}

fn owner_input(txid: Txid, vout: u32, value: u64, ext: &DerivedKey) -> Input {
    Input {
        prevout: OutPoint { txid, vout },
        sequence: 0xffff_fffe,
        keys: vec![InputKey::NonWitnessUtxo],
        non_witness_utxo: Some(PrevTx {
            txid,
            outputs: vec![TxOut {
                value,
                script: ext.script.clone(),
            }],
        }),
        witness_utxo: None,
        sighash: None,
        derivations: Vec::new(),
        tap_internal_key: None,
    }
}

/// An earlier payment to a payee's name, at an address no payee has now.
fn paid(payee: &str, amount: u64) -> Paid {
    Paid {
        payee: payee.into(),
        script: p2wpkh_script(0xbf, 9),
        amount,
    }
}

fn plain_output(value: u64, script: Bytes) -> Output {
    Output {
        txout: TxOut { value, script },
        keys: Vec::new(),
        derivations: Vec::new(),
        tap_internal_key: None,
    }
}

fn psbt_v0(txid: Txid, inputs: Vec<Input>, outputs: Vec<Output>) -> Psbt {
    Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid,
        tx_version: 2,
        locktime: 0,
        inputs,
        outputs,
    }
}

/// Hand arithmetic:
/// - P2WPKH dust threshold at Bitcoin Core's 3 sat/vB dust relay fee
///   (`aegis/phone-verifier.md` §5.1#1, `RulesSpec.lean` `dustLimit .p2wpkh`):
///   `(31 + 67) * 3 = 98 * 3 = 294` sats.
/// - Output 0 pays 50,000 sats to `payee_s` (`50_000 >= 294`, valid).
/// - Output 1 pays 100 sats to the same `payee_s` (`100 < 294`, `DustOutput`).
/// - Output 2 returns 49,400 sats to fresh internal index 0.
/// - Input 0 is verified 100,000 sats; `out_sum = 50_000 + 100 + 49_400 = 99_500`,
///   `fee = 100_000 - 99_500 = 500` sats.
/// - Nominal vsize (1 P2WPKH input, 3 P2WPKH outputs):
///   `base = 4 + 1 + 41 + 1 + 3 * (8 + 1 + 22) + 4 = 144` B,
///   `weight = 4 * 144 + 2 + 107 = 685` WU, `ceil(685 / 4) = 172` vB,
///   `fee_limit = min(20 * 172, 50_000) = 3_440` sats >= 500.
/// - `DustOutput` must appear at `Place::Output(1)` only.
#[test]
fn one_payee_script_on_two_outputs_places_dust_at_second_output_only() {
    let payee_s = p2wpkh_script(0xaa, 0);
    let ctx = base_context(vec![enrolled_payee("Alice", payee_s.clone())]);
    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);
    let p = psbt_v0(
        [0xa1; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(50_000, payee_s.clone()),
            plain_output(100, payee_s.clone()),
            plain_output(49_400, change0.script),
        ],
    );

    assert_eq!(
        located_findings(&ctx, &p),
        vec![(Place::Output(1), Finding::DustOutput(payee_s))]
    );
}

/// Hand arithmetic:
/// 1. Two outputs (30,000 and 20,000 sats) pay one enrolled payee script `payee_s`,
///    plus 49,500 sats change (`fee = 100_000 - 99_500 = 500` sats). Only output 1
///    carries a derivation entry with `origin.fingerprint == OWNER_FP`.
///    `OutputClaimsOwner` must appear at `Place::Output(1)` only.
/// 2. Two outputs (25,000 and 25,000 sats) pay the same fresh internal change
///    script `change0.script`, funded by 50,500 sats (`fee = 500` sats).
///    Output 0 carries `change0.origin` (matches); output 1 carries `change1.origin`
///    (path ends in 1 instead of 0, mismatching `change0.origin`).
///    Both outputs classify as `Change`, so `tx_findings` raises `SplitChange` at
///    `Place::Payment` (`2 > 1`), and `owner_metadata` raises
///    `OutputDerivationMismatch` at `Place::Output(1)` only.
#[test]
fn derivation_faults_on_second_identical_payee_or_change_output_report_output_one() {
    let payee_s = p2wpkh_script(0xab, 0);
    let ctx = base_context(vec![enrolled_payee("Alice", payee_s.clone())]);
    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);
    let change1 = derived_key(Chain::Internal, 1);

    let mut second_payee_claims_owner = plain_output(20_000, payee_s.clone());
    second_payee_claims_owner.derivations.push(Derivation {
        origin: change0.origin.clone(),
        tap: false,
        leaf_hashes: Vec::new(),
    });
    let p_payee = psbt_v0(
        [0xa2; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(30_000, payee_s.clone()),
            second_payee_claims_owner,
            plain_output(49_500, change0.script.clone()),
        ],
    );
    assert_eq!(
        located_findings(&ctx, &p_payee),
        vec![(Place::Output(1), Finding::OutputClaimsOwner(payee_s))]
    );

    let mut good_change = plain_output(25_000, change0.script.clone());
    good_change.keys = vec![OutputKey::Bip32Derivation];
    good_change.derivations = vec![Derivation {
        origin: change0.origin.clone(),
        tap: false,
        leaf_hashes: Vec::new(),
    }];

    let mut bad_change = plain_output(25_000, change0.script.clone());
    bad_change.keys = vec![OutputKey::Bip32Derivation];
    bad_change.derivations = vec![Derivation {
        origin: change1.origin,
        tap: false,
        leaf_hashes: Vec::new(),
    }];

    let mut ctx_change = base_context(Vec::new());
    ctx_change.chain.utxos[0].1.value = 50_500;
    let p_change = psbt_v0(
        [0xa3; 32],
        vec![owner_input([0x11; 32], 0, 50_500, &ext0)],
        vec![good_change, bad_change],
    );
    assert_eq!(
        located_findings(&ctx_change, &p_change),
        vec![
            (Place::Payment, Finding::SplitChange),
            (
                Place::Output(1),
                Finding::OutputDerivationMismatch(change0.script),
            ),
        ]
    );
}

/// Hand arithmetic:
/// - Outpoint `op` (100,000 sats on `ext0`) is spent by both input 0 and input 1.
/// - Input 0 sets `sighash = Some(1)` (`SIGHASH_ALL`, allowed by §5.1#5).
/// - Input 1 sets `sighash = Some(3)` (`SIGHASH_SINGLE`, forbidden by §5.1#5).
/// - Funded input sum across the two inputs: `100_000 + 100_000 = 200_000` sats;
///   outputs pay 50,000 sats to `payee_s` and 149,000 sats to `change0`
///   (`out_sum = 199_000`, `fee = 1_000` sats <= `fee_limit = min(20 * 209, 50_000) = 4_180`,
///   `debit = 200_000 - 149_000 = 51_000` sats <= 500,000).
/// - The owner intended 49,999 sats, so `IntendedAmountMismatch` is raised at `Payment`.
/// - Lean's `findings` lists `intendedFindings`, then `duplicateFindings`, then each input's
///   `inputFindings`: `DuplicateInput(op)` at `Input(0)` and `Input(1)`, then
///   `SighashNotAllowed(op)` at `Input(1)` only.
#[test]
fn duplicate_outpoint_with_bad_sighash_on_second_input_only() {
    let payee_s = p2wpkh_script(0xac, 0);
    let mut ctx = base_context(vec![enrolled_payee("Alice", payee_s.clone())]);
    ctx.intended = Some(Intended {
        payee: "Alice".into(),
        amount: 49_999,
        script: None,
    });
    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);

    let mut in0 = owner_input([0x11; 32], 0, 100_000, &ext0);
    in0.keys.push(InputKey::SighashType);
    in0.sighash = Some(1);

    let mut in1 = owner_input([0x11; 32], 0, 100_000, &ext0);
    in1.keys.push(InputKey::SighashType);
    in1.sighash = Some(3);

    let op = in0.prevout;
    let p = psbt_v0(
        [0xa4; 32],
        vec![in0, in1],
        vec![
            plain_output(50_000, payee_s),
            plain_output(149_000, change0.script),
        ],
    );

    assert_eq!(
        located_findings(&ctx, &p),
        vec![
            (
                Place::Payment,
                Finding::IntendedAmountMismatch("Alice".into()),
            ),
            (Place::Input(0), Finding::DuplicateInput(op)),
            (Place::Input(1), Finding::DuplicateInput(op)),
            (Place::Input(1), Finding::SighashNotAllowed(op)),
        ]
    );
}

/// Hand arithmetic:
/// - Output 0 and output 1 have identical `TxOut` (`25_000` sats to `payee_s`),
///   plus 49,500 sats change (`fee = 100_000 - 99_500 = 500` sats).
/// - Output 0 lists two disallowed PSBT v0 output keys (`RedeemScript` and
///   `Proprietary`); output 1 lists no keys.
/// - Both `OutputKeyNotAllowed` findings must carry `Place::Output(0)`.
#[test]
fn two_forbidden_keys_on_output_zero_and_none_on_identical_output_one() {
    let payee_s = p2wpkh_script(0xad, 0);
    let ctx = base_context(vec![enrolled_payee("Alice", payee_s.clone())]);
    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);

    let mut out0 = plain_output(25_000, payee_s.clone());
    out0.keys = vec![OutputKey::RedeemScript, OutputKey::Proprietary];
    let out1 = plain_output(25_000, payee_s.clone());

    let p = psbt_v0(
        [0xa5; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![out0, out1, plain_output(49_500, change0.script)],
    );

    assert_eq!(
        located_findings(&ctx, &p),
        vec![
            (
                Place::Output(0),
                Finding::OutputKeyNotAllowed(payee_s.clone(), OutputKey::RedeemScript),
            ),
            (
                Place::Output(0),
                Finding::OutputKeyNotAllowed(payee_s, OutputKey::Proprietary),
            ),
        ]
    );
}

/// Hand arithmetic (`clock = min(now, mtp) = 5_000_000`, `DAY = 86_400`,
/// `30 * DAY = 2_592_000`):
/// - Payee book has three entries:
///   - `payees[0]` ("Shop", `shop_s0`): `cap = 100_000`, `day_cap = 75_000`, `month_cap = 120_000`
///   - `payees[1]` ("Shop", `shop_s1`): `cap = 49_999`,  `day_cap = 70_000`, `month_cap = 110_000`
///   - `payees[2]` ("Other", `other_s`): `cap = 10_000`, `day_cap = 1_000`,   `month_cap = 1_000`
/// - Payment `p` (`txid = [0xa6; 32]`) pays `50_000` sats to `shop_s0` and `49_500`
///   sats change (`fee = 500` sats). `paidTo` sums by name, so both "Shop" entries
///   have `payment = 50_000`, and "Other" has `payment = 0`.
///
/// Four history configurations:
/// 1. Empty history:
///    - "Shop" entries 0 & 1: `payment = 50_000, day = 50_000, month = 50_000`
///    - "Other" entry 2:      `payment = 0, day = 0, month = 0`
///    - Exceeded: entry 1 `cap` (`49_999 < 50_000`) -> `Payee(1)`.
/// 2. 24h approval `h_day` at `time = 4_913_601` (`4_913_601 + 86_400 = 5_000_001 > 5_000_000`)
///    paying `[("Shop", 25_000), ("Other", 7_000)]`, plus ignored voided (`88_000`)
///    and same-txid (`77_000`) records:
///    - "Shop" entries 0 & 1: `payment = 50_000, day = 25_000 + 50_000 = 75_000, month = 75_000`
///    - "Other" entry 2:      `payment = 0, day = 7_000, month = 7_000` (unpaid in `p`, so no cap finding)
///    - Exceeded: entry 1 `cap` (`49_999 < 50_000`) -> `Payee(1)`,
///      entry 1 `day_cap` (`70_000 < 75_000`) -> `Payee(1)` (entry 0's total equals its
///      cap: `75_000 < 75_000` is false).
/// 3. 30d-only approval `h_month` at exact 24h expiry `time = 4_913_600`
///    (`4_913_600 + 86_400 = 5_000_000 <= 5_000_000`, excluded from 24h;
///    `4_913_600 + 2_592_000 = 7_505_600 > 5_000_000`, counted in 30d) paying
///    `[("Shop", 60_001)]`, plus an approval at exact 30d expiry `time = 2_408_000`
///    (`2_408_000 + 2_592_000 = 5_000_000 <= 5_000_000`, excluded from both) paying `99_000`:
///    - "Shop" entries 0 & 1: `payment = 50_000, day = 50_000, month = 60_001 + 50_000 = 110_001`
///    - Exceeded: entry 1 `cap` (`49_999 < 50_000`) -> `Payee(1)`,
///      entry 1 `month_cap` (`110_000 < 110_001`) -> `Payee(1)`.
/// 4. `h_day` raised to `25_001` and an approval of `44_999` in its last counted second of
///    the 30d window (`time = 2_408_001`, `2_408_001 + 2_592_000 = 5_000_001 > 5_000_000`):
///    - "Shop" entries 0 & 1: `payment = 50_000`, `day = 25_001 + 50_000 = 75_001`,
///      `month = 25_001 + 44_999 + 50_000 = 120_000`.
///    - Exceeded in rule order: `PayeeCapExceeded` at `Payee(1)`,
///      `PayeeDayCapExceeded` at `Payee(0)` and `Payee(1)`, `PayeeMonthCapExceeded` at
///      `Payee(1)` only (entry 0's total equals its cap: `120_000 < 120_000` is false).
#[test]
fn two_payee_entries_with_one_name_report_exact_payee_index_and_totals() {
    let shop_s0 = p2wpkh_script(0xb0, 0);
    let shop_s1 = p2wpkh_script(0xb1, 1);
    let other_s = p2wpkh_script(0xb2, 2);

    let payees = vec![
        Payee {
            cap: Some(100_000),
            day_cap: Some(75_000),
            month_cap: Some(120_000),
            ..enrolled_payee("Shop", shop_s0.clone())
        },
        Payee {
            cap: Some(49_999),
            day_cap: Some(70_000),
            month_cap: Some(110_000),
            ..enrolled_payee("Shop", shop_s1)
        },
        Payee {
            cap: Some(10_000),
            day_cap: Some(1_000),
            month_cap: Some(1_000),
            ..enrolled_payee("Other", other_s)
        },
    ];

    let mut ctx = base_context(payees);
    ctx.now = 5_000_000;
    ctx.chain.mtp = 5_000_000;
    ctx.chain.synced_at = 5_000_000;

    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);
    let txid = [0xa6; 32];
    let p = psbt_v0(
        txid,
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(50_000, shop_s0),
            plain_output(49_500, change0.script),
        ],
    );

    // 1. Without earlier approvals in either window.
    let zero_other = PayeeTotals {
        payment: 0,
        day: 0,
        month: 0,
    };
    let no_history_shop = PayeeTotals {
        payment: 50_000,
        day: 50_000,
        month: 50_000,
    };
    assert_eq!(
        payee_totals(&ctx, &p),
        vec![no_history_shop, no_history_shop, zero_other]
    );
    assert_eq!(
        located_findings(&ctx, &p),
        vec![(Place::Payee(1), Finding::PayeeCapExceeded("Shop".into()))]
    );

    let h_day = Approval {
        txid: [0xc1; 32],
        time: 4_913_601,
        debit: 32_000,
        voided: false,
        paid: vec![paid("Shop", 25_000), paid("Other", 7_000)],
    };
    let h_voided = Approval {
        txid: [0xc2; 32],
        time: 4_999_000,
        debit: 88_000,
        voided: true,
        paid: vec![paid("Shop", 88_000)],
    };
    let h_same_txid = Approval {
        txid,
        time: 4_999_000,
        debit: 77_000,
        voided: false,
        paid: vec![paid("Shop", 77_000)],
    };
    let h_expired_30d = Approval {
        txid: [0xc3; 32],
        time: 2_408_000,
        debit: 99_000,
        voided: false,
        paid: vec![paid("Shop", 99_000)],
    };

    // 2. Approval inside 24h window (plus voided, same-txid and >=30d-expired records).
    ctx.history = vec![
        h_day.clone(),
        h_voided.clone(),
        h_same_txid.clone(),
        h_expired_30d.clone(),
    ];
    let day_shop = PayeeTotals {
        payment: 50_000,
        day: 75_000,
        month: 75_000,
    };
    let day_other = PayeeTotals {
        payment: 0,
        day: 7_000,
        month: 7_000,
    };
    assert_eq!(payee_totals(&ctx, &p), vec![day_shop, day_shop, day_other]);
    assert_eq!(
        located_findings(&ctx, &p),
        vec![
            (Place::Payee(1), Finding::PayeeCapExceeded("Shop".into())),
            (Place::Payee(1), Finding::PayeeDayCapExceeded("Shop".into())),
        ]
    );

    // 3. Approval in 30d window only (at exact 24h expiry boundary `4_913_600`).
    ctx.history = vec![
        Approval {
            txid: [0xc4; 32],
            time: 4_913_600,
            debit: 60_001,
            voided: false,
            paid: vec![paid("Shop", 60_001)],
        },
        h_voided,
        h_same_txid,
        h_expired_30d,
    ];
    let month_only_shop = PayeeTotals {
        payment: 50_000,
        day: 50_000,
        month: 110_001,
    };
    assert_eq!(
        payee_totals(&ctx, &p),
        vec![month_only_shop, month_only_shop, zero_other]
    );
    assert_eq!(
        located_findings(&ctx, &p),
        vec![
            (Place::Payee(1), Finding::PayeeCapExceeded("Shop".into())),
            (
                Place::Payee(1),
                Finding::PayeeMonthCapExceeded("Shop".into()),
            ),
        ]
    );

    // 4. Separate approvals in both 24h (`25_001`) and 30d-only (`44_999`, last counted second) windows.
    ctx.history = vec![
        Approval {
            paid: vec![paid("Shop", 25_001), paid("Other", 7_000)],
            ..h_day
        },
        Approval {
            txid: [0xc5; 32],
            time: 2_408_001,
            debit: 44_999,
            voided: false,
            paid: vec![paid("Shop", 44_999)],
        },
    ];
    let both_shop = PayeeTotals {
        payment: 50_000,
        day: 75_001,
        month: 120_000,
    };
    assert_eq!(
        payee_totals(&ctx, &p),
        vec![both_shop, both_shop, day_other]
    );
    assert_eq!(
        located_findings(&ctx, &p),
        vec![
            (Place::Payee(1), Finding::PayeeCapExceeded("Shop".into())),
            (Place::Payee(0), Finding::PayeeDayCapExceeded("Shop".into())),
            (Place::Payee(1), Finding::PayeeDayCapExceeded("Shop".into())),
            (
                Place::Payee(1),
                Finding::PayeeMonthCapExceeded("Shop".into()),
            ),
        ]
    );
}

/// Hand arithmetic (`RulesSpec.lean` `coolingEnd e = e.enrolledAt + max e.coolingOff 86400`):
/// - "Alice" (`alice_s`): `enrolled_at = 1_000_000`, `cooling_off = 172_800` (48 h)
///   -> `cooling_end = 1_000_000 + 172_800 = 1_172_800`.
/// - "Bob" (`bob_s`): `enrolled_at = 1_000_000`, `cooling_off = 3_600` (< 86,400 s floor)
///   -> `cooling_end = 1_000_000 + 86_400 = 1_086_400`.
/// - "Carol" lists `alice_s` too, with `cooling_end = 1_100_000 + 86_400 = 1_186_400`.
///   `payeeOf` takes the first entry in book order, so `alice_s` stays Alice's.
/// - Payment outputs: output 0 is `change0` (`None`), output 1 pays `alice_s`
///   (`Some(1_172_800)`).
/// - At `min(now, mtp) = 1_172_799` (`end - 1`, via either `now` or `mtp`),
///   `PayeeCoolingOff("Alice")` is raised at `Place::Output(1)`.
/// - At `now = mtp = 1_172_800` (`end`) and `1_172_801` (`end + 1`), no finding
///   is raised, while `cooling_off_ends` still returns `[None, Some(1_172_800)]`.
/// - With `Intended { payee: "Alice", amount: 30_000, script: None }` and two more
///   outputs paying "Bob" (10,000 sats each, one script), `UnintendedPayee(bob_s)` is
///   located at `Place::Output(2)` and `Place::Output(3)`.
#[test]
fn cooling_off_ends_on_each_side_of_boundary_and_unintended_payee_place() {
    let alice_s = p2wpkh_script(0xd0, 0);
    let bob_s = p2wpkh_script(0xd1, 1);
    let alice = Payee {
        enrolled_at: 1_000_000,
        cooling_off: 172_800,
        ..enrolled_payee("Alice", alice_s.clone())
    };
    let bob = Payee {
        enrolled_at: 1_000_000,
        cooling_off: 3_600,
        ..enrolled_payee("Bob", bob_s.clone())
    };
    let carol = Payee {
        enrolled_at: 1_100_000,
        ..enrolled_payee("Carol", alice_s.clone())
    };

    let mut ctx = base_context(vec![alice, bob, carol]);
    let ext0 = derived_key(Chain::External, 0);
    let change0 = derived_key(Chain::Internal, 0);
    let p = psbt_v0(
        [0xa7; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(49_500, change0.script.clone()),
            plain_output(50_000, alice_s.clone()),
        ],
    );

    // Self and unknown outputs also give `None`, while enrolled payees give `Some(cooling_end)`.
    let ext1 = derived_key(Chain::External, 1);
    let unknown_s = p2wpkh_script(0xdf, 9);
    let p_roles = psbt_v0(
        [0xa9; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(10_000, change0.script.clone()),
            plain_output(10_000, ext1.script),
            plain_output(10_000, unknown_s),
            plain_output(30_000, alice_s.clone()),
            plain_output(30_000, bob_s.clone()),
        ],
    );
    assert_eq!(
        cooling_off_ends(&ctx, &p_roles),
        vec![None, None, None, Some(1_172_800), Some(1_086_400)]
    );

    let ends = cooling_off_ends(&ctx, &p);
    assert_eq!(ends, vec![None, Some(1_172_800)]);
    let end = u64::try_from(ends[1].expect("enrolled payee end")).expect("fits u64");
    assert_eq!(end, 1_172_800);

    // 1 second before `end` on the phone clock (`mtp` already past `end`).
    ctx.now = end - 1;
    ctx.chain.mtp = end + 500;
    ctx.chain.synced_at = ctx.now;
    assert_eq!(
        located_findings(&ctx, &p),
        vec![(Place::Output(1), Finding::PayeeCoolingOff("Alice".into()))]
    );
    assert_eq!(cooling_off_ends(&ctx, &p), vec![None, Some(1_172_800)]);

    // 1 second before `end` on the chain MTP (`now` already past `end`).
    ctx.now = end + 500;
    ctx.chain.mtp = end - 1;
    ctx.chain.synced_at = ctx.now;
    assert_eq!(
        located_findings(&ctx, &p),
        vec![(Place::Output(1), Finding::PayeeCoolingOff("Alice".into()))]
    );

    // Exact `end` and `end + 1` on both clocks: cooling-off has passed.
    for t in [end, end + 1] {
        ctx.now = t;
        ctx.chain.mtp = t;
        ctx.chain.synced_at = t;
        assert_eq!(located_findings(&ctx, &p), Vec::new());
        assert_eq!(check(&ctx, &p), Decision::Matched);
        assert_eq!(cooling_off_ends(&ctx, &p), vec![None, Some(1_172_800)]);
    }

    // `UnintendedPayee` gets `Place::Output(n)` while `IntendedOutputCount` gets `Place::Payment`.
    ctx.now = 1_200_000;
    ctx.chain.mtp = 1_200_000;
    ctx.chain.synced_at = 1_200_000;
    ctx.intended = Some(Intended {
        payee: "Alice".into(),
        amount: 30_000,
        script: None,
    });
    let p_unintended = psbt_v0(
        [0xa8; 32],
        vec![owner_input([0x11; 32], 0, 100_000, &ext0)],
        vec![
            plain_output(49_500, change0.script),
            plain_output(30_000, alice_s),
            plain_output(10_000, bob_s.clone()),
            plain_output(10_000, bob_s.clone()),
        ],
    );
    assert_eq!(
        cooling_off_ends(&ctx, &p_unintended),
        vec![None, Some(1_172_800), Some(1_086_400), Some(1_086_400)]
    );
    assert_eq!(
        located_findings(&ctx, &p_unintended),
        vec![
            (Place::Payment, Finding::IntendedOutputCount("Alice".into()),),
            (Place::Output(2), Finding::UnintendedPayee(bob_s.clone())),
            (Place::Output(3), Finding::UnintendedPayee(bob_s)),
        ]
    );
}

/// Across every vector exported from `lean/aegis-checker/AegisChecker/Vectors.lean`,
/// dropping places from `located_findings` equals `findings` (and `v.all_findings`),
/// every `Place` index is in bounds for `inputs`, `outputs` or `payees`, and the
/// indexed item matches the finding's payload.
#[test]
fn every_lean_vector_matches_findings_and_places_are_in_range() {
    let vectors = lean_vectors();
    assert!(vectors.len() >= 174, "only {} vectors", vectors.len());
    for v in &vectors {
        let loc = located_findings(&v.ctx, &v.psbt);
        let stripped: Vec<Finding> = loc.iter().map(|(_, f)| f.clone()).collect();
        assert_eq!(
            stripped,
            findings(&v.ctx, &v.psbt),
            "{}: located_findings without places differs from findings",
            v.name
        );
        assert_eq!(stripped, v.all_findings, "{}: differs from Lean", v.name);

        let totals = payee_totals(&v.ctx, &v.psbt);
        assert_eq!(totals.len(), v.ctx.payees.len(), "{}", v.name);
        let ends = cooling_off_ends(&v.ctx, &v.psbt);
        assert_eq!(ends.len(), v.psbt.outputs.len(), "{}", v.name);

        for (place, f) in &loc {
            match *place {
                Place::Input(n) => {
                    assert!(
                        n < v.psbt.inputs.len(),
                        "{}: Input({n}) out of range for {} inputs ({f:?})",
                        v.name,
                        v.psbt.inputs.len()
                    );
                    match f {
                        Finding::DuplicateInput(op)
                        | Finding::InputKeyNotAllowed(op, _)
                        | Finding::PrevTxMismatch(op)
                        | Finding::PrevIndexMissing(op)
                        | Finding::FundingConflict(op)
                        | Finding::FundingMissing(op)
                        | Finding::InputNotOwned(op)
                        | Finding::SighashNotAllowed(op)
                        | Finding::InputDerivationMismatch(op)
                        | Finding::RelativeTimelock(op)
                        | Finding::RelativeLockAge(op) => {
                            assert_eq!(*op, v.psbt.inputs[n].prevout, "{}", v.name);
                        }
                        other => panic!("{}: non-input finding at Input({n}): {other:?}", v.name),
                    }
                }
                Place::Output(n) => {
                    assert!(
                        n < v.psbt.outputs.len(),
                        "{}: Output({n}) out of range for {} outputs ({f:?})",
                        v.name,
                        v.psbt.outputs.len()
                    );
                    match f {
                        Finding::OutputKeyNotAllowed(s, _)
                        | Finding::OutputDerivationMismatch(s)
                        | Finding::OutputClaimsOwner(s)
                        | Finding::NonStandardOutput(s)
                        | Finding::UnknownOutput(s)
                        | Finding::SelfInPayment(s)
                        | Finding::DustOutput(s)
                        | Finding::UnintendedPayee(s) => {
                            assert_eq!(*s, v.psbt.outputs[n].txout.script, "{}", v.name);
                        }
                        Finding::PayeeCoolingOff(_) => {
                            assert!(ends[n].is_some(), "{}: cooling-off without end", v.name);
                        }
                        other => {
                            panic!("{}: non-output finding at Output({n}): {other:?}", v.name)
                        }
                    }
                }
                Place::Payee(n) => {
                    assert!(
                        n < v.ctx.payees.len(),
                        "{}: Payee({n}) out of range for {} payees ({f:?})",
                        v.name,
                        v.ctx.payees.len()
                    );
                    let e = &v.ctx.payees[n];
                    let t = totals[n];
                    match f {
                        Finding::PayeeCapExceeded(name) => {
                            assert_eq!(name, &e.name, "{}", v.name);
                            assert!((e.cap.expect("cap") as Amount) < t.payment, "{}", v.name);
                        }
                        Finding::PayeeDayCapExceeded(name) => {
                            assert_eq!(name, &e.name, "{}", v.name);
                            assert!(t.payment > 0, "{}", v.name);
                            assert!(
                                (e.day_cap.expect("day_cap") as Amount) < t.day,
                                "{}",
                                v.name
                            );
                        }
                        Finding::PayeeMonthCapExceeded(name) => {
                            assert_eq!(name, &e.name, "{}", v.name);
                            assert!(t.payment > 0, "{}", v.name);
                            assert!(
                                (e.month_cap.expect("month_cap") as Amount) < t.month,
                                "{}",
                                v.name
                            );
                        }
                        other => panic!("{}: non-payee finding at Payee({n}): {other:?}", v.name),
                    }
                }
                Place::Payment => {
                    assert!(
                        !matches!(
                            f,
                            Finding::DuplicateInput(_)
                                | Finding::InputKeyNotAllowed(..)
                                | Finding::PrevTxMismatch(_)
                                | Finding::PrevIndexMissing(_)
                                | Finding::FundingConflict(_)
                                | Finding::FundingMissing(_)
                                | Finding::InputNotOwned(_)
                                | Finding::SighashNotAllowed(_)
                                | Finding::InputDerivationMismatch(_)
                                | Finding::RelativeTimelock(_)
                                | Finding::RelativeLockAge(_)
                                | Finding::OutputKeyNotAllowed(..)
                                | Finding::OutputDerivationMismatch(_)
                                | Finding::OutputClaimsOwner(_)
                                | Finding::NonStandardOutput(_)
                                | Finding::UnknownOutput(_)
                                | Finding::SelfInPayment(_)
                                | Finding::PayeeCoolingOff(_)
                                | Finding::DustOutput(_)
                                | Finding::UnintendedPayee(_)
                                | Finding::PayeeCapExceeded(_)
                                | Finding::PayeeDayCapExceeded(_)
                                | Finding::PayeeMonthCapExceeded(_)
                        ),
                        "{}: item finding placed on Payment: {f:?}",
                        v.name
                    );
                }
            }
        }
    }
}

/// Many outputs (1,000 and 8,000) to one payee that is still cooling off take
/// near-linear work in `located_findings`, with each finding placed on its own
/// `Output(i)`.
#[test]
fn many_cooling_off_payee_outputs_locate_in_near_linear_work() {
    let payee_s = p2wpkh_script(0xe0, 0);
    let mut payee = enrolled_payee("Cooling", payee_s.clone());
    // Enrolled at `now = 2_000_000`: cooling-off ends at `2_086_400 > 2_000_000`.
    payee.enrolled_at = 2_000_000;
    let mut ctx = base_context(vec![payee]);
    ctx.chain.utxos[0].1.value = 100_000_000;
    let ext0 = derived_key(Chain::External, 0);
    let input = owner_input([0x11; 32], 0, 100_000_000, &ext0);
    let out = plain_output(1_000, payee_s);

    let build = |k: usize| psbt_v0([0xe1; 32], vec![input.clone()], vec![out.clone(); k]);
    work_harness::assert_near_linear("cooling-off payee outputs", 1_000, build, |p| {
        let loc = located_findings(&ctx, p);
        let cooling: Vec<usize> = loc
            .iter()
            .filter_map(|(pl, f)| match (pl, f) {
                (Place::Output(n), Finding::PayeeCoolingOff(_)) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(cooling.len(), p.outputs.len());
        assert_eq!(cooling.first().copied(), Some(0));
        assert_eq!(cooling.last().copied(), Some(p.outputs.len() - 1));
    });
}

/// Many unknown outputs (1,000 and 8,000) take near-linear work in
/// `located_findings`, with each `UnknownOutput` placed on its own `Output(i)`.
#[test]
fn many_unknown_outputs_locate_in_near_linear_work() {
    let mut ctx = base_context(Vec::new());
    ctx.chain.utxos[0].1.value = 100_000_000;
    let ext0 = derived_key(Chain::External, 0);
    let input = owner_input([0x11; 32], 0, 100_000_000, &ext0);

    let build = |k: usize| {
        let outputs = (0..k as u32)
            .map(|i| plain_output(1_000, p2wpkh_script(0xee, i)))
            .collect();
        psbt_v0([0xe2; 32], vec![input.clone()], outputs)
    };
    work_harness::assert_near_linear("unknown outputs", 1_000, build, |p| {
        let loc = located_findings(&ctx, p);
        let unknown: Vec<usize> = loc
            .iter()
            .filter_map(|(pl, f)| match (pl, f) {
                (Place::Output(n), Finding::UnknownOutput(_)) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(unknown.len(), p.outputs.len());
        assert_eq!(unknown.first().copied(), Some(0));
        assert_eq!(unknown.last().copied(), Some(p.outputs.len() - 1));
    });
}

/// Many inputs (1,500 and 12,000), with the first and last sharing an outpoint,
/// take near-linear work in `located_findings`.
#[test]
fn many_inputs_locate_in_near_linear_work() {
    let v = &lean_vectors()[0];
    let proto = v.psbt.inputs[0].clone();
    let build = |k: usize| {
        let mut p = v.psbt.clone();
        p.inputs = (0..k as u32)
            .map(|n| {
                let mut i = proto.clone();
                i.prevout = OutPoint {
                    txid: [0x42; 32],
                    vout: n,
                };
                i
            })
            .collect();
        p.inputs[k - 1].prevout.vout = 0;
        p
    };
    work_harness::assert_near_linear("located inputs", 1_500, build, |p| {
        let loc = located_findings(&v.ctx, p);
        let dups: Vec<usize> = loc
            .iter()
            .filter_map(|(pl, f)| match (pl, f) {
                (Place::Input(n), Finding::DuplicateInput(_)) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(dups, vec![0, p.inputs.len() - 1]);
    });
}
