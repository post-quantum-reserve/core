//! The text the app's chain source writes for a small wallet, by hand.

use aegis_chain::wallet::{Snapshot, UsedScript, WalletTx};
use aegis_check::rules::{Chain, OutPoint, PerChain, TxOut};
use aegis_check::tx::{Tx, TxIn};
use aegis_jni::codec::{chain_encode, hex, txid_display, ChainOrigin};

#[test]
fn the_snapshot_text_is_as_worked_by_hand_and_stops_at_the_limit() {
    // Receive address 0 is paid at height 5 and spent at height 7, with change
    // to change address 2 in a block and an unconfirmed payment to address 3.
    let (a, b, c) = (vec![0xaa; 2], vec![0xbb; 2], vec![0xcc; 70]);
    let tx = |txid, script: &Vec<u8>, value, witness: Vec<Vec<u8>>| Tx {
        version: 2,
        locktime: 0,
        inputs: vec![TxIn { prevout: OutPoint { txid, vout: 0 }, script_sig: vec![], sequence: 0, witness }],
        outputs: vec![TxOut { value, script: script.clone() }],
    };
    let paid = tx([9; 32], &a, 1_000, vec![]);
    let spent = tx(paid.txid(), &b, 900, vec![vec![1; 3]]);
    let arriving = tx([8; 32], &c, u64::MAX, vec![vec![2; 3]]);
    let used = |chain, index, script: &Vec<u8>, confirmed| UsedScript { chain, index, script: script.clone(), confirmed };
    let found = |t: &Tx, height| WalletTx { txid: t.txid(), raw: t.serialize(), tx: t.clone(), height, proof: None };
    let s = Snapshot {
        network: aegis_chain::Network::Regtest,
        tip_height: 10,
        tip_hash: [[0xab; 31].as_slice(), &[0xcd]].concat().try_into().unwrap(),
        mtp: 77,
        synced_at: 88,
        // A real wallet would have 2 here. The writer copies it, so `None` shows
        // how a chain with nothing used is written.
        highest_used: PerChain { external: Some(0), internal: None },
        window: PerChain { external: 5, internal: 6 },
        // Found in this order: confirmed ones go first.
        used: vec![used(Chain::External, 3, &c, false), used(Chain::External, 0, &a, true), used(Chain::Internal, 2, &b, true)],
        txs: vec![found(&arriving, None), found(&paid, Some(5)), found(&spent, Some(7))],
    };
    let origin = ChainOrigin { account: "me".into(), window: s.window };
    let state = s.chain_state(s.window, Vec::new());
    let write = |max| chain_encode(&s, &state, &s.spends(), &origin, 99, max);
    let (p, q) = (txid_display(&paid.txid()), txid_display(&spent.txid()));
    let raw = |t: &Tx| hex(&t.serialize());
    let want = [
        format!(r#"{{"block":{{"hash":"cd{}","time":99}},"confirmations":[{{"n":6,"txid":"{p}","vout":0}},{{"n":4,"txid":"{q}","vout":0}}],"#, "ab".repeat(31)),
        r#""highest_used":{"external":0,"internal":null},"mtp":77,"#.into(),
        r#""origin":{"account":"me","window":{"external":5,"internal":6}},"#.into(),
        format!(r#""spends":[{{"by":"{q}","n":4,"txid":"{p}","vout":0}}],"synced_at":88,"tip":10,"#),
        format!(r#""txs":["{}","{}"],"unconfirmed":["{}"],"used":["aaaa","bbbb"],"#, raw(&paid), raw(&spent), "cc".repeat(70)),
        format!(r#""utxos":[{{"script":"aaaa","txid":"{p}","value":1000,"vout":0}},{{"script":"bbbb","txid":"{q}","value":900,"vout":0}}],"#),
        format!(r#""wallet":{{"heights":[5,7],"paths":[[0,0],[1,2],[0,3]],"pending":["{}"]}}}}"#, raw(&arriving)),
    ]
    .concat();
    assert_eq!(write(want.len()).unwrap(), want);
    assert_eq!(write(want.len() - 1), None);
}
