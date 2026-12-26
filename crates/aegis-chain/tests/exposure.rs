//! Hand-worked exposure and leftover-coin calculations (`aegis/phone-verifier.md` §4.6).
//!
//! Keys and output scripts `0/0`, `0/1` and `1/0` are the published BIP 84
//! (CC0-1.0) and BIP 86 test vectors. The other BIP 84 account keys were derived
//! from the same test mnemonic with a separate standard-library Python BIP 32
//! script. Every coin total is worked out by hand in the test comments without
//! calling the functions under test.

use aegis_chain::exposure::{
    account_exposure, address_exposures, coins_left_behind, keys_to_record, AccountExposure,
    AddressExposure, CoinAmounts, LeftBehind,
};
use aegis_chain::wallet::{Snapshot, UsedScript, WalletTx};
use aegis_chain::{from_hex, Network};
use aegis_check::rules::{Amount, Chain, OutPoint, PerChain, ScriptKind, TxOut, Txid};
use aegis_check::tx::{parse_tx, Tx, TxIn};

fn hex(s: &str) -> Vec<u8> {
    from_hex(s).expect("valid hex")
}

fn txid_tag(tag: u8) -> Txid {
    [tag; 32]
}

fn make_wtx(
    tag: u8,
    height: Option<u64>,
    inputs: Vec<(OutPoint, Vec<Vec<u8>>)>,
    outputs: Vec<(u64, Vec<u8>)>,
) -> WalletTx {
    let tx = Tx {
        version: 2,
        inputs: inputs
            .into_iter()
            .map(|(prevout, witness)| TxIn {
                prevout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness,
            })
            .collect(),
        outputs: outputs
            .into_iter()
            .map(|(value, script)| TxOut { value, script })
            .collect(),
        locktime: 0,
    };
    let raw = tx.serialize();
    WalletTx {
        txid: txid_tag(tag),
        raw,
        tx,
        height,
        proof: None,
    }
}

fn make_snapshot(used: Vec<UsedScript>, txs: Vec<WalletTx>) -> Snapshot {
    Snapshot {
        network: Network::Regtest,
        tip_height: 100,
        tip_hash: [0xaa; 32],
        mtp: 1_700_000_000,
        synced_at: 1_700_000_100,
        highest_used: PerChain {
            external: None,
            internal: None,
        },
        window: PerChain {
            external: 20,
            internal: 20,
        },
        used,
        txs,
    }
}

// BIP 84 account 0 (`m/84'/0'/0'`, mnemonic "abandon ... about")
// compressed keys and P2WPKH scripts (`0x0014 || HASH160(pubkey)`):
// - 0/0 (`bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`):
//   pubkey = 0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c
//   script = 0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2
// - 0/1 (`bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g`):
//   pubkey = 03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77
//   script = 00149c90f934ea51fa0f6504177043e0908da6929983
// - 0/2:
//   pubkey = 038ffea936b2df76bf31220ebd56a34b30c6b86f40d3bd92664e2f5f98488dddfa
//   script = 00140d0a4c5855ee698ae52872a147248c189fdff7c3
// - 0/3:
//   pubkey = 03de7490bcca92a2fb57d782c3fd60548ce3a842cad6f3a8d4e76d1f2ff7fcdb89
//   script = 001447e8cfa1e26ffc460468348a9cb218d0346a3778
// - 0/4:
//   pubkey = 03995137c8eb3b223c904259e9b571a8939a0ec99b0717684c3936407ca8538c1b
//   script = 0014d97cc009122c6ac9f405852249d8892b5037d07d
// - 0/5:
//   pubkey = 0284ae0efbe5cb35b24036d48d49d3c55a84fa75552bd162fc3a2a55e2997dd459
//   script = 0014984420485959d0da23e7fe902bf315814cc7b64b
// - 1/0 (`bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el`):
//   pubkey = 03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6
//   script = 00143e34985dca6fddc9fb369940e4c7d8e2873f529c
// - 1/1:
//   pubkey = 03dcf71df71c755b3af46f7e84b4182e6291cec5a8c630f775638a739da29adcb6
//   script = 00144227d834f1aae95273f0c87495f4ff0cb3665452
const BIP84_E0_KEY: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
const BIP84_E0_SCRIPT: &str = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2";
const BIP84_E1_KEY: &str = "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77";
const BIP84_E1_SCRIPT: &str = "00149c90f934ea51fa0f6504177043e0908da6929983";
const BIP84_E2_KEY: &str = "038ffea936b2df76bf31220ebd56a34b30c6b86f40d3bd92664e2f5f98488dddfa";
const BIP84_E2_SCRIPT: &str = "00140d0a4c5855ee698ae52872a147248c189fdff7c3";
const BIP84_E3_KEY: &str = "03de7490bcca92a2fb57d782c3fd60548ce3a842cad6f3a8d4e76d1f2ff7fcdb89";
const BIP84_E3_SCRIPT: &str = "001447e8cfa1e26ffc460468348a9cb218d0346a3778";
const BIP84_E4_KEY: &str = "03995137c8eb3b223c904259e9b571a8939a0ec99b0717684c3936407ca8538c1b";
const BIP84_E4_SCRIPT: &str = "0014d97cc009122c6ac9f405852249d8892b5037d07d";
const BIP84_E5_KEY: &str = "0284ae0efbe5cb35b24036d48d49d3c55a84fa75552bd162fc3a2a55e2997dd459";
const BIP84_E5_SCRIPT: &str = "0014984420485959d0da23e7fe902bf315814cc7b64b";
const BIP84_I0_KEY: &str = "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6";
const BIP84_I0_SCRIPT: &str = "00143e34985dca6fddc9fb369940e4c7d8e2873f529c";
const BIP84_I1_SCRIPT: &str = "00144227d834f1aae95273f0c87495f4ff0cb3665452";

// Foreign destination script (`0x0014 || [0x11; 20]`).
const FOREIGN_SCRIPT: &str = "00141111111111111111111111111111111111111111";

// Published BIP 86 account 0 (`m/86'/0'/0'`, mnemonic "abandon ... about")
// P2TR scripts (`0x5120 || output_key`):
// - 0/0 (`bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr`):
//   5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c
// - 0/1 (`bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh`):
//   5120a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb
// - 1/0 (`bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7`):
//   5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc
const BIP86_E0_SCRIPT: &str =
    "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
const BIP86_E1_SCRIPT: &str =
    "5120a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb";
const BIP86_I0_SCRIPT: &str =
    "5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc";

#[test]
fn p2wpkh_histories_cover_every_address_state_and_account_split() {
    // Hand-worked P2WPKH history across seven BIP 84 account 0 addresses:
    //
    // 1. Never spent (`0/0`):
    //    - tx 1 (height 10) pays 0/0 vout 0 = 100_000 sats (confirmed, unspent).
    //    - tx 2 (unconfirmed) pays 0/0 vout 0 = 25_000 sats (unconfirmed, unspent).
    //    -> key_is_public = false
    //    -> confirmed_unspent = 100_000, pending_spend = 0, unconfirmed_incoming = 25_000.
    //
    // 2. Spent and emptied (`0/1`):
    //    - tx 3 (height 11) pays 0/1 vout 0 = 80_000 sats.
    //    - tx 4 (height 12) spends (tx 3, vout 0) to FOREIGN = 79_000 sats.
    //    -> key_is_public = true
    //    -> confirmed_unspent = 0, pending_spend = 0, unconfirmed_incoming = 0.
    //
    // 3. Spent then paid again (`0/2`):
    //    - tx 5 (height 13) pays 0/2 vout 0 = 60_000 sats.
    //    - tx 6 (height 14) spends (tx 5, vout 0) to FOREIGN = 59_000 sats.
    //    - tx 7 (height 15) pays 0/2 vout 0 = 40_000 sats (confirmed reuse).
    //    - tx 8 (unconfirmed) pays 0/2 vout 0 = 15_000 sats (unconfirmed reuse).
    //    -> key_is_public = true
    //    -> confirmed_unspent = 40_000, pending_spend = 0, unconfirmed_incoming = 15_000.
    //
    // 4. Partly spent (`0/3`):
    //    - tx 9 (height 16) pays 0/3 vout 0 = 50_000 sats.
    //    - tx 10 (height 17) pays 0/3 vout 0 = 30_000 sats.
    //    - tx 11 (height 18) spends only (tx 9, vout 0) to FOREIGN = 49_000 sats;
    //      (tx 10, vout 0) = 30_000 sats stays unspent behind the now-public key.
    //    -> key_is_public = true
    //    -> confirmed_unspent = 30_000, pending_spend = 0, unconfirmed_incoming = 0.
    //
    // 5. Spend still unconfirmed (`0/4`):
    //    - tx 12 (height 19) pays 0/4 vout 0 = 90_000 sats.
    //    - tx 13 (height 20) pays 0/4 vout 0 = 12_000 sats.
    //    - tx 14 (unconfirmed) spends (tx 12, vout 0) to FOREIGN = 89_000 sats.
    //      (tx 12, vout 0) = 90_000 sats is spent only by an unconfirmed tx (still at risk),
    //      while (tx 13, vout 0) = 12_000 sats is confirmed unspent behind the exposed key.
    //    -> key_is_public = true
    //    -> confirmed_unspent = 12_000, pending_spend = 90_000, unconfirmed_incoming = 0.
    //
    // 6. Hidden funding (`1/0`):
    //    - Server omitted an older funding tx `tx 0xfe` that paid 1/0, and also served:
    //      * tx 15 (height 21) paying 1/0 vout 0 = 70_000 sats (unspent).
    //      * tx 16 (height 22) spending the missing `(tx 0xfe, vout 0)` with witness
    //        `[dummy_sig, BIP84_I0_KEY]` (whose HASH160 is 1/0's script) and paying
    //        another address (`1/1`) so it stayed in `snapshot.txs`.
    //    -> Because tx 16's witness carries 1/0's compressed public key, 1/0 is
    //       detected as public even without `tx 0xfe` in `snapshot.txs`.
    //    -> key_is_public = true
    //    -> confirmed_unspent = 70_000, pending_spend = 0, unconfirmed_incoming = 0.
    //
    // 7. Twice-paid in one transaction (`1/1`):
    //    - tx 16 (height 22) pays 1/1 twice: vout 0 = 21_000 sats and vout 1 = 34_000 sats.
    //    - No spend of 1/1 exists.
    //    -> key_is_public = false
    //    -> confirmed_unspent = 21_000 + 34_000 = 55_000, pending_spend = 0,
    //       unconfirmed_incoming = 0.
    //
    // Hand-summed account totals for P2WPKH:
    // - Exposed addresses (`0/1`, `0/2`, `0/3`, `0/4`, `1/0`):
    //   * confirmed_unspent    = 0 + 40_000 + 30_000 + 12_000 + 70_000 = 152_000
    //   * pending_spend        = 0 + 0 + 0 + 90_000 + 0                =  90_000
    //   * unconfirmed_incoming = 0 + 15_000 + 0 + 0 + 0                =  15_000
    // - Unexposed addresses (`0/0`, `1/1`):
    //   * confirmed_unspent    = 100_000 + 55_000                      = 155_000
    //   * pending_spend        = 0 + 0                                 =       0
    //   * unconfirmed_incoming = 25_000 + 0                            =  25_000

    let e0 = hex(BIP84_E0_SCRIPT);
    let e1 = hex(BIP84_E1_SCRIPT);
    let e2 = hex(BIP84_E2_SCRIPT);
    let e3 = hex(BIP84_E3_SCRIPT);
    let e4 = hex(BIP84_E4_SCRIPT);
    let i0 = hex(BIP84_I0_SCRIPT);
    let i1 = hex(BIP84_I1_SCRIPT);
    let foreign = hex(FOREIGN_SCRIPT);

    let dummy_sig = vec![0x30; 71];
    let ext_in = |tag: u8| {
        (
            OutPoint {
                txid: txid_tag(tag),
                vout: 0,
            },
            vec![dummy_sig.clone()],
        )
    };

    let txs = vec![
        // 1. 0/0 never spent
        make_wtx(1, Some(10), vec![ext_in(0xa1)], vec![(100_000, e0.clone())]),
        make_wtx(2, None, vec![ext_in(0xa2)], vec![(25_000, e0.clone())]),
        // 2. 0/1 spent and emptied
        make_wtx(3, Some(11), vec![ext_in(0xa3)], vec![(80_000, e1.clone())]),
        make_wtx(
            4,
            Some(12),
            vec![(
                OutPoint {
                    txid: txid_tag(3),
                    vout: 0,
                },
                vec![dummy_sig.clone(), hex(BIP84_E1_KEY)],
            )],
            vec![(79_000, foreign.clone())],
        ),
        // 3. 0/2 spent then paid again
        make_wtx(5, Some(13), vec![ext_in(0xa5)], vec![(60_000, e2.clone())]),
        make_wtx(
            6,
            Some(14),
            vec![(
                OutPoint {
                    txid: txid_tag(5),
                    vout: 0,
                },
                vec![dummy_sig.clone(), hex(BIP84_E2_KEY)],
            )],
            vec![(59_000, foreign.clone())],
        ),
        make_wtx(7, Some(15), vec![ext_in(0xa7)], vec![(40_000, e2.clone())]),
        make_wtx(8, None, vec![ext_in(0xa8)], vec![(15_000, e2.clone())]),
        // 4. 0/3 partly spent
        make_wtx(9, Some(16), vec![ext_in(0xa9)], vec![(50_000, e3.clone())]),
        make_wtx(10, Some(17), vec![ext_in(0xaa)], vec![(30_000, e3.clone())]),
        make_wtx(
            11,
            Some(18),
            vec![(
                OutPoint {
                    txid: txid_tag(9),
                    vout: 0,
                },
                vec![dummy_sig.clone(), hex(BIP84_E3_KEY)],
            )],
            vec![(49_000, foreign.clone())],
        ),
        // 5. 0/4 spend still unconfirmed
        make_wtx(12, Some(19), vec![ext_in(0xac)], vec![(90_000, e4.clone())]),
        make_wtx(13, Some(20), vec![ext_in(0xad)], vec![(12_000, e4.clone())]),
        make_wtx(
            14,
            None,
            vec![(
                OutPoint {
                    txid: txid_tag(12),
                    vout: 0,
                },
                vec![dummy_sig.clone(), hex(BIP84_E4_KEY)],
            )],
            vec![(89_000, foreign)],
        ),
        // 6 & 7. 1/0 hidden-funding spend via witness key + 1/1 paid twice in one tx
        make_wtx(15, Some(21), vec![ext_in(0xaf)], vec![(70_000, i0.clone())]),
        make_wtx(
            16,
            Some(22),
            vec![(
                OutPoint {
                    txid: txid_tag(0xfe), // hidden funding tx omitted by server
                    vout: 0,
                },
                vec![dummy_sig, hex(BIP84_I0_KEY)],
            )],
            vec![(21_000, i1.clone()), (34_000, i1.clone())],
        ),
    ];

    let used = vec![
        UsedScript {
            chain: Chain::External,
            index: 0,
            script: e0.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 1,
            script: e1.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 2,
            script: e2.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 3,
            script: e3.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 4,
            script: e4.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::Internal,
            index: 0,
            script: i0.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::Internal,
            index: 1,
            script: i1.clone(),
            confirmed: true,
        },
    ];

    let snap = make_snapshot(used, txs);
    let got = address_exposures(&snap, &[]);

    let want = vec![
        AddressExposure {
            chain: Chain::External,
            index: 0,
            script: e0,
            key_is_public: false,
            amounts: CoinAmounts {
                confirmed_unspent: 100_000,
                pending_spend: 0,
                unconfirmed_incoming: 25_000,
            },
        },
        AddressExposure {
            chain: Chain::External,
            index: 1,
            script: e1,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 0,
                pending_spend: 0,
                unconfirmed_incoming: 0,
            },
        },
        AddressExposure {
            chain: Chain::External,
            index: 2,
            script: e2,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 40_000,
                pending_spend: 0,
                unconfirmed_incoming: 15_000,
            },
        },
        AddressExposure {
            chain: Chain::External,
            index: 3,
            script: e3,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 30_000,
                pending_spend: 0,
                unconfirmed_incoming: 0,
            },
        },
        AddressExposure {
            chain: Chain::External,
            index: 4,
            script: e4,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 12_000,
                pending_spend: 90_000,
                unconfirmed_incoming: 0,
            },
        },
        AddressExposure {
            chain: Chain::Internal,
            index: 0,
            script: i0,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 70_000,
                pending_spend: 0,
                unconfirmed_incoming: 0,
            },
        },
        AddressExposure {
            chain: Chain::Internal,
            index: 1,
            script: i1,
            key_is_public: false,
            amounts: CoinAmounts {
                confirmed_unspent: 55_000,
                pending_spend: 0,
                unconfirmed_incoming: 0,
            },
        },
    ];

    assert_eq!(got, want);

    let totals = account_exposure(&snap, ScriptKind::P2wpkh, &[]);
    assert_eq!(
        totals,
        Some(AccountExposure::P2wpkh {
            exposed: CoinAmounts {
                confirmed_unspent: 152_000,
                pending_spend: 90_000,
                unconfirmed_incoming: 15_000,
            },
            unexposed: CoinAmounts {
                confirmed_unspent: 155_000,
                pending_spend: 0,
                unconfirmed_incoming: 25_000,
            },
        })
    );
    // Unsupported script kinds return None.
    assert_eq!(account_exposure(&snap, ScriptKind::P2pkh, &[]), None);
}

#[test]
fn unconfirmed_incoming_spent_and_rbf_replaced_confirmed_spend() {
    // Additional edge cases worked out by hand:
    // - `0/0` receives an unconfirmed incoming coin (tx 1, 45_000 sats), and an
    //   unconfirmed child (tx 2) already spends (tx 1, vout 0).
    //   -> `0/0`'s key is now public (spent by unconfirmed tx 2), and the coin is
    //      at risk until tx 2 confirms: `pending_spend = 45_000`,
    //      `unconfirmed_incoming = 0`.
    // - `0/1` receives a confirmed coin (tx 3, height 10, 65_000 sats) that is
    //   referenced by both an unconfirmed RBF attempt (tx 4) and a confirmed
    //   replacement (tx 5, height 11), in either order in `snapshot.txs`.
    //   -> Confirmed spend wins over unconfirmed spend: `pending_spend = 0`,
    //      `confirmed_unspent = 0`, `key_is_public = true`.
    let e0 = hex(BIP84_E0_SCRIPT);
    let e1 = hex(BIP84_E1_SCRIPT);
    let foreign = hex(FOREIGN_SCRIPT);

    let txs = vec![
        make_wtx(1, None, vec![], vec![(45_000, e0.clone())]),
        make_wtx(
            2,
            None,
            vec![(
                OutPoint {
                    txid: txid_tag(1),
                    vout: 0,
                },
                vec![],
            )],
            vec![(44_000, foreign.clone())],
        ),
        make_wtx(3, Some(10), vec![], vec![(65_000, e1.clone())]),
        // Confirmed spend listed BEFORE unconfirmed spend to verify order independence.
        make_wtx(
            5,
            Some(11),
            vec![(
                OutPoint {
                    txid: txid_tag(3),
                    vout: 0,
                },
                vec![],
            )],
            vec![(64_000, foreign.clone())],
        ),
        make_wtx(
            4,
            None,
            vec![(
                OutPoint {
                    txid: txid_tag(3),
                    vout: 0,
                },
                vec![],
            )],
            vec![(63_500, foreign)],
        ),
    ];

    let used = vec![
        UsedScript {
            chain: Chain::External,
            index: 0,
            script: e0.clone(),
            confirmed: false,
        },
        UsedScript {
            chain: Chain::External,
            index: 1,
            script: e1.clone(),
            confirmed: true,
        },
    ];

    let snap = make_snapshot(used, txs);
    let addrs = address_exposures(&snap, &[]);
    assert_eq!(
        addrs,
        vec![
            AddressExposure {
                chain: Chain::External,
                index: 0,
                script: e0,
                key_is_public: true,
                amounts: CoinAmounts {
                    confirmed_unspent: 0,
                    pending_spend: 45_000,
                    unconfirmed_incoming: 0,
                },
            },
            AddressExposure {
                chain: Chain::External,
                index: 1,
                script: e1,
                key_is_public: true,
                amounts: CoinAmounts::default(),
            },
        ]
    );
}

#[test]
fn hidden_funding_spend_is_found_by_a_key_starting_with_02() {
    // The server left out the transaction that paid `0/5` before. Tx 1 (height 10)
    // pays `0/5` 20_000 sats. Tx 2 (height 11) spends the missing coin with 0/5's
    // key, which starts with 0x02, in its witness.
    // -> the key is public and 20_000 sats sit behind it.
    let e5 = hex(BIP84_E5_SCRIPT);
    let missing = OutPoint {
        txid: txid_tag(0xfe),
        vout: 0,
    };
    let snap = make_snapshot(
        vec![UsedScript {
            chain: Chain::External,
            index: 5,
            script: e5.clone(),
            confirmed: true,
        }],
        vec![
            make_wtx(1, Some(10), vec![], vec![(20_000, e5.clone())]),
            make_wtx(
                2,
                Some(11),
                vec![(missing, vec![vec![0x30; 71], hex(BIP84_E5_KEY)])],
                vec![(9_000, hex(FOREIGN_SCRIPT))],
            ),
        ],
    );
    assert_eq!(
        address_exposures(&snap, &[]),
        vec![AddressExposure {
            chain: Chain::External,
            index: 5,
            script: e5,
            key_is_public: true,
            amounts: CoinAmounts {
                confirmed_unspent: 20_000,
                pending_spend: 0,
                unconfirmed_incoming: 0,
            },
        }]
    );
}

#[test]
fn p2tr_addresses_have_public_keys_from_start_and_return_single_total() {
    // Hand-worked BIP 86 P2TR history:
    // - `0/0` (never spent):
    //   * tx 1 (height 10) pays 0/0 = 200_000 sats (confirmed, unspent).
    //   * tx 2 (unconfirmed) pays 0/0 = 33_000 sats (unconfirmed, unspent).
    //   -> key_is_public = true even though 0/0 has never been spent, because
    //      a P2TR script carries its tweaked x-only key from the start.
    // - `0/1` (spend still unconfirmed):
    //   * tx 3 (height 11) pays 0/1 = 120_000 sats.
    //   * tx 4 (unconfirmed) spends (tx 3, vout 0) to FOREIGN = 119_000 sats.
    //   -> key_is_public = true, pending_spend = 120_000.
    // - `1/0` (spent and confirmed, then paid again):
    //   * tx 5 (height 12) pays 1/0 = 75_000 sats.
    //   * tx 6 (height 13) spends (tx 5, vout 0) to FOREIGN = 74_000 sats.
    //   * tx 7 (height 14) pays 1/0 = 50_000 sats.
    //   -> key_is_public = true, confirmed_unspent = 50_000.
    //
    // Hand-summed single P2TR account total (no exposed/unexposed split):
    // - confirmed_unspent    = 200_000 + 0 + 50_000 = 250_000
    // - pending_spend        = 0 + 120_000 + 0      = 120_000
    // - unconfirmed_incoming = 33_000 + 0 + 0       =  33_000

    let tr_e0 = hex(BIP86_E0_SCRIPT);
    let tr_e1 = hex(BIP86_E1_SCRIPT);
    let tr_i0 = hex(BIP86_I0_SCRIPT);
    let foreign = hex(FOREIGN_SCRIPT);
    let schnorr_sig = vec![0x42; 64];

    let txs = vec![
        make_wtx(1, Some(10), vec![], vec![(200_000, tr_e0.clone())]),
        make_wtx(2, None, vec![], vec![(33_000, tr_e0.clone())]),
        make_wtx(3, Some(11), vec![], vec![(120_000, tr_e1.clone())]),
        make_wtx(
            4,
            None,
            vec![(
                OutPoint {
                    txid: txid_tag(3),
                    vout: 0,
                },
                vec![schnorr_sig.clone()],
            )],
            vec![(119_000, foreign.clone())],
        ),
        make_wtx(5, Some(12), vec![], vec![(75_000, tr_i0.clone())]),
        make_wtx(
            6,
            Some(13),
            vec![(
                OutPoint {
                    txid: txid_tag(5),
                    vout: 0,
                },
                vec![schnorr_sig],
            )],
            vec![(74_000, foreign)],
        ),
        make_wtx(7, Some(14), vec![], vec![(50_000, tr_i0.clone())]),
    ];

    let used = vec![
        UsedScript {
            chain: Chain::External,
            index: 0,
            script: tr_e0.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 1,
            script: tr_e1.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::Internal,
            index: 0,
            script: tr_i0.clone(),
            confirmed: true,
        },
    ];

    let snap = make_snapshot(used, txs);
    let addrs = address_exposures(&snap, &[]);
    assert!(addrs.iter().all(|a| a.key_is_public));
    assert_eq!(
        addrs[0].amounts,
        CoinAmounts {
            confirmed_unspent: 200_000,
            pending_spend: 0,
            unconfirmed_incoming: 33_000,
        }
    );
    assert_eq!(
        addrs[1].amounts,
        CoinAmounts {
            confirmed_unspent: 0,
            pending_spend: 120_000,
            unconfirmed_incoming: 0,
        }
    );
    assert_eq!(
        addrs[2].amounts,
        CoinAmounts {
            confirmed_unspent: 50_000,
            pending_spend: 0,
            unconfirmed_incoming: 0,
        }
    );

    assert_eq!(
        account_exposure(&snap, ScriptKind::P2tr, &[]),
        Some(AccountExposure::P2tr(CoinAmounts {
            confirmed_unspent: 250_000,
            pending_spend: 120_000,
            unconfirmed_incoming: 33_000,
        }))
    );
}

#[test]
fn planned_payment_reports_only_addresses_with_unspent_coins_left_behind() {
    // Hand-worked leftover calculation for a planned payment:
    //
    // Known snapshot history:
    // - Address `0/0` has four outputs across history:
    //   * (tx 1, vout 0) = 50_000 sats (confirmed) -> planned payment spends this
    //   * (tx 2, vout 0) = 30_000 sats (confirmed) -> untouched, unspent -> LEFT BEHIND
    //   * (tx 3, vout 0) = 11_000 sats (unconfirmed) -> untouched, unspent -> LEFT BEHIND
    //   * (tx 4, vout 0) = 20_000 sats (confirmed) -> already spent by unconfirmed tx 5 -> NOT left
    //   Hand sum left on `0/0` = 30_000 + 11_000 = 41_000 sats.
    //
    // - Address `0/1` has two outputs in one transaction (tx 6, height 15):
    //   * (tx 6, vout 0) = 18_000 sats (confirmed) -> planned payment spends this
    //   * (tx 6, vout 1) = 22_000 sats (confirmed) -> planned payment ALSO spends this
    //   Hand sum left on `0/1` = 0 -> omitted from result.
    //
    // - Address `0/2` has two outputs:
    //   * (tx 7, vout 0) = 40_000 sats (confirmed) -> already spent by confirmed tx 8 -> NOT left
    //   * (tx 9, vout 0) = 25_000 sats (confirmed) -> planned payment spends this
    //   Hand sum left on `0/2` = 0 -> omitted from result.
    //
    // - Address `1/0` has two outputs in one transaction (tx 10, height 18):
    //   * (tx 10, vout 0) = 14_000 sats (confirmed) -> planned payment spends this
    //   * (tx 10, vout 1) = 9_000 sats (confirmed) -> untouched, unspent -> LEFT BEHIND
    //   Hand sum left on `1/0` = 9_000 sats.
    //
    // - Address `1/1` has one unspent output (tx 11, vout 0 = 99_000 sats),
    //   but the planned payment does NOT spend from `1/1` at all -> omitted.
    //
    // Expected result (in first-seen input script order):
    //   [(0/0, 41_000), (1/0, 9_000)]

    let e0 = hex(BIP84_E0_SCRIPT);
    let e1 = hex(BIP84_E1_SCRIPT);
    let e2 = hex(BIP84_E2_SCRIPT);
    let i0 = hex(BIP84_I0_SCRIPT);
    let i1 = hex(BIP84_I1_SCRIPT);
    let foreign = hex(FOREIGN_SCRIPT);

    let txs = vec![
        make_wtx(1, Some(10), vec![], vec![(50_000, e0.clone())]),
        make_wtx(2, Some(11), vec![], vec![(30_000, e0.clone())]),
        make_wtx(3, None, vec![], vec![(11_000, e0.clone())]),
        make_wtx(4, Some(12), vec![], vec![(20_000, e0.clone())]),
        make_wtx(
            5,
            None,
            vec![(
                OutPoint {
                    txid: txid_tag(4),
                    vout: 0,
                },
                vec![],
            )],
            vec![(19_000, foreign.clone())],
        ),
        make_wtx(
            6,
            Some(15),
            vec![],
            vec![(18_000, e1.clone()), (22_000, e1.clone())],
        ),
        make_wtx(7, Some(16), vec![], vec![(40_000, e2.clone())]),
        make_wtx(
            8,
            Some(17),
            vec![(
                OutPoint {
                    txid: txid_tag(7),
                    vout: 0,
                },
                vec![],
            )],
            vec![(39_000, foreign)],
        ),
        make_wtx(9, Some(17), vec![], vec![(25_000, e2.clone())]),
        make_wtx(
            10,
            Some(18),
            vec![],
            vec![(14_000, i0.clone()), (9_000, i0.clone())],
        ),
        make_wtx(11, Some(19), vec![], vec![(99_000, i1.clone())]),
    ];

    let used = vec![
        UsedScript {
            chain: Chain::External,
            index: 0,
            script: e0.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 1,
            script: e1.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::External,
            index: 2,
            script: e2.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::Internal,
            index: 0,
            script: i0.clone(),
            confirmed: true,
        },
        UsedScript {
            chain: Chain::Internal,
            index: 1,
            script: i1,
            confirmed: true,
        },
    ];

    let snap = make_snapshot(used, txs);

    let planned = [
        (
            OutPoint {
                txid: txid_tag(6),
                vout: 0,
            },
            e1.as_slice(),
        ),
        (
            OutPoint {
                txid: txid_tag(1),
                vout: 0,
            },
            e0.as_slice(),
        ),
        (
            OutPoint {
                txid: txid_tag(6),
                vout: 1,
            },
            e1.as_slice(),
        ),
        (
            OutPoint {
                txid: txid_tag(9),
                vout: 0,
            },
            e2.as_slice(),
        ),
        (
            OutPoint {
                txid: txid_tag(10),
                vout: 0,
            },
            i0.as_slice(),
        ),
    ];

    let left = coins_left_behind(&snap, planned);
    assert_eq!(
        left,
        vec![
            LeftBehind {
                script: e0,
                amount: 41_000,
            },
            LeftBehind {
                script: i0,
                amount: 9_000,
            },
        ]
    );

    assert_eq!(coins_left_behind(&snap, core::iter::empty()), Vec::new());
}

#[test]
fn server_invented_u64_max_values_sum_without_overflow_or_panic() {
    // Hand arithmetic for three `u64::MAX` (`18_446_744_073_709_551_615`) outputs:
    // 3 * (2^64 - 1) = 3 * 18_446_744_073_709_551_615 = 55_340_232_221_128_654_845.
    // Two left behind when one of the three is spent by a planned payment:
    // 2 * (2^64 - 1) = 36_893_488_147_419_103_230.
    const THREE_U64_MAX: Amount = 55_340_232_221_128_654_845;
    const TWO_U64_MAX: Amount = 36_893_488_147_419_103_230;

    let e0 = hex(BIP84_E0_SCRIPT);
    let txs = vec![make_wtx(
        1,
        None,
        vec![],
        vec![
            (u64::MAX, e0.clone()),
            (u64::MAX, e0.clone()),
            (u64::MAX, e0.clone()),
        ],
    )];
    let used = vec![UsedScript {
        chain: Chain::External,
        index: 0,
        script: e0.clone(),
        confirmed: false,
    }];
    let snap = make_snapshot(used, txs);

    let addrs = address_exposures(&snap, &[]);
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].amounts.unconfirmed_incoming, THREE_U64_MAX);

    assert_eq!(
        account_exposure(&snap, ScriptKind::P2wpkh, &[]),
        Some(AccountExposure::P2wpkh {
            exposed: CoinAmounts::default(),
            unexposed: CoinAmounts {
                confirmed_unspent: 0,
                pending_spend: 0,
                unconfirmed_incoming: THREE_U64_MAX,
            },
        })
    );

    let left = coins_left_behind(
        &snap,
        [(
            OutPoint {
                txid: txid_tag(1),
                vout: 0,
            },
            e0.as_slice(),
        )],
    );
    assert_eq!(
        left,
        vec![LeftBehind {
            script: e0,
            amount: TWO_U64_MAX,
        }]
    );
}

#[test]
fn a_replaced_spend_does_not_hide_a_coin_from_the_leftover_warning() {
    // `0/1` holds coin A (tx 1, 50_000 sats) and coin B (tx 2, 30_000 sats), both
    // confirmed. Unconfirmed tx 3 spends A and B, and tx 5 also does, with 70_000
    // sats of change back to `0/1`. The fee bump, tx 4, spends only A.
    let e1 = hex(BIP84_E1_SCRIPT);
    let foreign = hex(FOREIGN_SCRIPT);
    let coin = |tag| OutPoint {
        txid: txid_tag(tag),
        vout: 0,
    };
    let (a, b) = (coin(1), coin(2));
    let leftover = |spends: &[(u8, Option<u64>, &[OutPoint])], planned: OutPoint| {
        let mut txs = vec![
            make_wtx(1, Some(10), vec![], vec![(50_000, e1.clone())]),
            make_wtx(2, Some(11), vec![], vec![(30_000, e1.clone())]),
            // Coin C (5_000 sats), for a payment unrelated to A and B.
            make_wtx(9, Some(12), vec![], vec![(5_000, e1.clone())]),
        ];
        for (tag, height, inputs) in spends {
            let inputs = inputs.iter().map(|op| (*op, vec![])).collect();
            txs.push(make_wtx(
                *tag,
                *height,
                inputs,
                if *tag == 5 {
                    vec![(70_000, e1.clone())]
                } else {
                    vec![(1_000, foreign.clone())]
                },
            ));
        }
        let used = vec![UsedScript {
            chain: Chain::External,
            index: 1,
            script: e1.clone(),
            confirmed: true,
        }];
        let left = coins_left_behind(&make_snapshot(used, txs), [(planned, e1.as_slice())]);
        left.iter().map(|l| l.amount).sum::<Amount>()
    };
    let both: (u8, Option<u64>, &[OutPoint]) = (3, None, &[a, b]);
    let bump: (u8, Option<u64>, &[OutPoint]) = (4, None, &[a]);

    // Checking the bump before it is sent: B stays behind, and so does C.
    assert_eq!(leftover(&[both], a), 30_000 + 5_000);
    // Checking it again when the server lists both, in either order.
    assert_eq!(leftover(&[both, bump], a), 30_000 + 5_000);
    assert_eq!(leftover(&[bump, both], a), 30_000 + 5_000);
    // Change of the payment being replaced disappears with it.
    let with_change: (u8, Option<u64>, &[OutPoint]) = (5, None, &[a, b]);
    assert_eq!(leftover(&[with_change], a), 30_000 + 5_000);
    // It still counts for an unrelated payment of C, where A and B are on their way out,
    // and once it has confirmed.
    assert_eq!(leftover(&[with_change], coin(9)), 70_000);
    let mined: (u8, Option<u64>, &[OutPoint]) = (5, Some(13), &[a, b]);
    assert_eq!(leftover(&[mined], coin(9)), 70_000);
    // Paying from A itself, C is still left on the address, as well as the change.
    assert_eq!(leftover(&[mined], a), 70_000 + 5_000);
    // A payment of C while both are listed: the two conflict, so neither counts.
    assert_eq!(leftover(&[both, bump], coin(9)), 50_000 + 30_000);
    // A payment of C with no conflict: A and B are on their way out.
    assert_eq!(leftover(&[both], coin(9)), 0);
    // The original confirmed after all: A and B are gone, whatever else is listed.
    let confirmed: (u8, Option<u64>, &[OutPoint]) = (3, Some(13), &[a, b]);
    assert_eq!(leftover(&[confirmed, bump], coin(9)), 0);
}

#[test]
fn only_lasting_evidence_is_worth_recording() {
    // Each address is paid once at height 10. `0/0` is then spent at height 11
    // with an empty witness: the block is the evidence. `0/1` is spent by an
    // unconfirmed transaction without a key, and `0/5` by one that carries its
    // key without a signature. Whoever holds the account's extended public key
    // can invent both.
    let [e0, e1, e5] = [BIP84_E0_SCRIPT, BIP84_E1_SCRIPT, BIP84_E5_SCRIPT].map(hex);
    let used = |index, script: &Vec<u8>| UsedScript {
        chain: Chain::External,
        index,
        script: script.clone(),
        confirmed: true,
    };
    let coin = |vout| OutPoint {
        txid: txid_tag(1),
        vout,
    };
    let to = || vec![(900, hex(FOREIGN_SCRIPT))];
    let funding = make_wtx(
        1,
        Some(10),
        vec![],
        vec![
            (1_000, e0.clone()),
            (1_000, e1.clone()),
            (1_000, e5.clone()),
        ],
    );
    let all = vec![used(0, &e0), used(1, &e1), used(5, &e5)];
    let snap = make_snapshot(
        all.clone(),
        vec![
            funding.clone(),
            make_wtx(2, Some(11), vec![(coin(0), vec![])], to()),
            make_wtx(3, None, vec![(coin(1), vec![vec![0x30; 71]])], to()),
            make_wtx(
                4,
                None,
                vec![(coin(2), vec![vec![0x30; 71], hex(BIP84_E5_KEY)])],
                to(),
            ),
        ],
    );
    assert_eq!(keys_to_record(&snap), std::slice::from_ref(&e0));
    // All three count as public while listed, the last two only for that long.
    let public = |s: &Snapshot, r: &[Vec<u8>]| -> Vec<bool> {
        let a = address_exposures(s, r);
        a.iter().map(|a| a.key_is_public).collect()
    };
    assert_eq!(public(&snap, &[]), [true, true, true]);
    let later = make_snapshot(all, vec![funding]);
    assert_eq!(public(&later, &[]), [false, false, false]);
    assert_eq!(public(&later, &[e0, e5]), [true, false, true]);
    // Only the recorded coin moves to the exposed side.
    assert_eq!(
        account_exposure(&later, ScriptKind::P2wpkh, &keys_to_record(&snap)),
        Some(AccountExposure::P2wpkh {
            exposed: CoinAmounts {
                confirmed_unspent: 1_000,
                ..CoinAmounts::default()
            },
            unexposed: CoinAmounts {
                confirmed_unspent: 2_000,
                ..CoinAmounts::default()
            },
        })
    );
}

#[test]
fn a_key_in_the_witness_of_a_confirmed_transaction_is_not_recorded() {
    // Neither the txid nor the inclusion proof covers a witness. Tx 2 is in a
    // block and spends coins the phone does not know; the server put the keys
    // of `0/0` and `0/5` into it. Tx 3 really spends `0/1`, and the server
    // added `0/5`'s key to that input.
    let [e0, e1, e5] = [BIP84_E0_SCRIPT, BIP84_E1_SCRIPT, BIP84_E5_SCRIPT].map(hex);
    let used = [(0, &e0), (1, &e1), (5, &e5)].map(|(index, script)| UsedScript {
        chain: Chain::External,
        index,
        script: script.clone(),
        confirmed: true,
    });
    let out = |tag, vout| OutPoint {
        txid: txid_tag(tag),
        vout,
    };
    let forged = |key: &str| vec![vec![0x30; 71], hex(key)];
    let pay = [&e0, &e1, &e5].map(|s| (1_000, s.clone()));
    let snap = make_snapshot(
        used.to_vec(),
        vec![
            make_wtx(1, Some(10), vec![], pay.to_vec()),
            make_wtx(
                2,
                Some(11),
                vec![
                    (out(0xfe, 0), forged(BIP84_E0_KEY)),
                    (out(0xfe, 1), forged(BIP84_E5_KEY)),
                ],
                vec![(900, e0.clone())],
            ),
            make_wtx(3, Some(12), vec![(out(1, 1), forged(BIP84_E5_KEY))], vec![]),
        ],
    );
    assert_eq!(keys_to_record(&snap), [e1]);
    // While the server shows them, they count.
    let shown = address_exposures(&snap, &[]);
    assert!(shown.iter().all(|a| a.key_is_public));
}

/// BIP 143's native P2WPKH example: input 1 spends 6 BTC and is signed.
#[test]
fn a_signature_that_verifies_is_worth_recording_before_it_confirms() {
    let vectors = include_str!("../../aegis-check/tests/data/bip143_vectors.txt");
    let line = vectors.lines().find(|l| l.starts_with("p2wpkh ")).unwrap();
    let v: Vec<&str> = line.split(' ').collect();
    let (key, sig) = (hex(v[7]), hex(v[8]));
    let script = [vec![0, 20], hex(v[3])[3..23].to_vec()].concat();
    let mut spend = parse_tx(&hex(v[1]), false).unwrap();
    let coin = spend.inputs[1].prevout;
    let record = |tx: &Tx, value| {
        let used = UsedScript {
            chain: Chain::External,
            index: 0,
            script: script.clone(),
            confirmed: true,
        };
        let mut outputs = vec![(7, hex(FOREIGN_SCRIPT)); coin.vout as usize];
        outputs.push((value, script.clone()));
        let mut funding = make_wtx(1, Some(10), vec![], outputs);
        funding.txid = coin.txid;
        let mut pending = make_wtx(2, None, vec![], vec![]);
        pending.tx = tx.clone();
        keys_to_record(&make_snapshot(vec![used], vec![pending, funding]))
    };
    let mut other = sig.clone();
    other[40] ^= 1;
    spend.inputs[1].witness = vec![sig, key.clone()];
    assert_eq!(record(&spend, 600_000_000), std::slice::from_ref(&script));
    // The same signature over anything else proves nothing.
    assert!(record(&spend, 600_000_001).is_empty());
    let mut changed = spend.clone();
    changed.outputs[0].value += 1;
    assert!(record(&changed, 600_000_000).is_empty());
    spend.inputs[1].witness = vec![other, key];
    assert!(record(&spend, 600_000_000).is_empty());
}

#[test]
fn a_server_cannot_make_the_phone_check_endless_signatures() {
    // BIP 143's signed spend, listed after invented spends of the same coin.
    // The limit is 64 checks. Behind 64 invented ones the real one is not
    // reached, and is recorded once it confirms.
    let vectors = include_str!("../../aegis-check/tests/data/bip143_vectors.txt");
    let line = vectors.lines().find(|l| l.starts_with("p2wpkh ")).unwrap();
    let v: Vec<&str> = line.split(' ').collect();
    let script = [vec![0, 20], hex(v[3])[3..23].to_vec()].concat();
    let mut real = parse_tx(&hex(v[1]), false).unwrap();
    let coin = real.inputs[1].prevout;
    real.inputs[1].witness = vec![hex(v[8]), hex(v[7])];
    let recorded = |decoys: usize, height| {
        let mut txs = vec![make_wtx(1, Some(10), vec![], vec![])];
        txs[0].txid = coin.txid;
        let foreign = TxOut {
            value: 7,
            script: hex(FOREIGN_SCRIPT),
        };
        txs[0].tx.outputs = vec![foreign; coin.vout as usize];
        txs[0].tx.outputs.push(TxOut {
            value: 600_000_000,
            script: script.clone(),
        });
        for _ in 0..decoys {
            txs.push(make_wtx(
                2,
                None,
                vec![(coin, vec![vec![0x30; 71], hex(v[7])])],
                vec![],
            ));
        }
        let mut last = make_wtx(3, height, vec![], vec![]);
        last.tx = real.clone();
        txs.push(last);
        let used = UsedScript {
            chain: Chain::External,
            index: 0,
            script: script.clone(),
            confirmed: true,
        };
        keys_to_record(&make_snapshot(vec![used], txs)).len()
    };
    assert_eq!(recorded(63, None), 1);
    assert_eq!(recorded(64, None), 0);
    assert_eq!(recorded(64, Some(11)), 1);
}

#[test]
fn a_taproot_address_needs_no_record() {
    let tr = hex(BIP86_E0_SCRIPT);
    let coin = OutPoint {
        txid: txid_tag(1),
        vout: 0,
    };
    let snap = make_snapshot(
        vec![UsedScript {
            chain: Chain::External,
            index: 0,
            script: tr.clone(),
            confirmed: true,
        }],
        vec![
            make_wtx(1, Some(10), vec![], vec![(1_000, tr)]),
            make_wtx(2, Some(11), vec![(coin, vec![vec![0x42; 64]])], vec![]),
        ],
    );
    assert!(keys_to_record(&snap).is_empty());
}

/// The history for the nonce comparison (§5.4 step 6). Coins are counted as the
/// owner's only when their transaction is known and pays a used address.
#[test]
fn earlier_spends_name_the_owners_coins_and_nobody_elses() {
    let (mine, other) = (hex(BIP84_E0_SCRIPT), hex(FOREIGN_SCRIPT));
    let op = |tag: u8, vout| OutPoint {
        txid: txid_tag(tag),
        vout,
    };
    let used = vec![UsedScript {
        chain: Chain::External,
        index: 0,
        script: mine.clone(),
        confirmed: true,
    }];
    let pay = |v, s: &Vec<u8>| (v, s.clone());
    let txs = vec![
        // Listed before the transaction it spends. Input 0 spends an unknown
        // coin, 1 someone else's, 2 the owner's 70,000.
        make_wtx(
            2,
            None,
            vec![(op(9, 0), vec![]), (op(1, 0), vec![]), (op(1, 1), vec![])],
            vec![pay(1_000, &other)],
        ),
        make_wtx(
            1,
            Some(50),
            vec![(op(8, 0), vec![])],
            vec![pay(5_000, &other), pay(70_000, &mine), pay(60_000, &mine)],
        ),
        make_wtx(
            3,
            Some(60),
            vec![(op(1, 2), vec![])],
            vec![pay(59_000, &other)],
        ),
    ];
    let s = make_snapshot(used, txs);
    let got: Vec<_> = s
        .earlier_spends()
        .iter()
        .map(|e| {
            let values: Vec<_> = e.funding.iter().map(|f| f.map(|o| o.value)).collect();
            (e.tx.outputs[0].value, values, e.confirmed)
        })
        .collect();
    assert_eq!(
        got,
        [
            (1_000, vec![None, None, Some(70_000)], false),
            (59_000, vec![Some(60_000)], true),
        ]
    );
}
