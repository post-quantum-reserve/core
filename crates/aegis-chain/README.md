# aegis-chain

Chain source for the Aegis phone verifier ([aegis/phone-verifier.md](../../aegis/phone-verifier.md) §5.5, with the §13 Q4 default: an Electrum server the owner names). It gives the checker in [crates/aegis-check](../aegis-check/README.md) the chain state that the computer must not supply: used address indices for the gap limit and change window (§5.3), tip height and median time past (§5.2 locktime, §5.6 timed hold), funding outputs as full previous transactions (§5.1#2), confirmations, and the time of the last complete sync.

```sh
cargo test -p aegis-chain
```

No test touches the network. The server replies come from an independent Python model of a regtest chain and an Electrum server ([gen_regtest.py](tests/data/gen_regtest.py)), from a real mainnet block, and from Bitcoin Core's own test values.

## What is checked

Nothing the server sends is trusted.

| Server answer | Check | Module |
| --- | --- | --- |
| Headers | Anchored at a pinned checkpoint (height and hash). Below it, headers are accepted by hash link only. Above it, each header must pass Bitcoin Core's header rules: link to its parent, the exact `bits` the difficulty rules require (2016-block retargets, testnet4's 20-minute rule and BIP 94), proof of work under that target and the network limit, timestamp above the median time past of the 11 blocks before it, and at most two hours ahead of the phone's clock. | [header.rs](src/header.rs), [chain.rs](src/chain.rs) |
| Tip and reorgs | The announced tip must be the last header served. A branch that forks from the held chain is adopted only if it has more work than the headers it replaces, and never below the checkpoint. A server on the held chain but behind it changes nothing: the sync fails with `ServerBehind` and the previous snapshot stays, since that server may not know the newest blocks' transactions. Headers are requested in full chunks of up to 2016 (a short reply is refused, so a server cannot force one round trip per header) and checked chunk by chunk as they arrive, and one sync adds at most `MAX_NEW_HEADERS` (105,120, about two years) above the store, so a server cannot make the phone buffer junk. Backfill below the store links each chunk top down before asking for the next, adds at most the same number per call, and when it is called directly (`ChainSource::backfill`, to the wallet's birth height) keeps what it linked, so a deep backfill finishes over several calls. A sync keeps no headers from a failed attempt, since the height that asked for them is the server's unproven claim. | [chain.rs](src/chain.rs) |
| Transactions | Must parse and hash to the txid asked for. A 64-byte stripped transaction is refused (CVE-2017-12842). | [wallet.rs](src/wallet.rs) |
| Confirmation heights | The Merkle branch must lead to the root of the held header at that height. A height above the tip is refused. | [merkle.rs](src/merkle.rs), [wallet.rs](src/wallet.rs) |
| History | Each transaction is at most 400,000 bytes (`MAX_TX_BYTES`) and one sync downloads at most `max_sync_bytes` (16 MiB by default) of transactions. Every other reply is bounded before it is parsed: 8 KiB for the version, tip and Merkle replies, about 170 bytes a header, and `history_reply_limit` (256 KiB by default) per history. Up to 99 notifications of at most 4 KiB each are skipped while waiting for a reply. An entry that neither pays the queried script nor spends an output paying that same script is dropped before any Merkle proof or backfill is asked for it, and only the snapshot's transactions are kept between syncs, as the download cache too (no second copy), at most `max_kept_bytes` (32 MiB by default) in all, cached or new. Each transaction is downloaded and verified at most once a sync, and each examination of a transaction not yet kept, once per history that lists it, counts towards `max_examined_bytes` (192 MiB by default; a listing of an already kept or repeated txid costs one lookup), so repeating large transactions across many histories ends the sync instead of the phone's CPU. The stored state is held to the same caps on `decode`, which also refuses a repeated txid. An address counts as used when a transaction whose bytes hash to the listed txid pays it, confirmed or not (an unconfirmed one has no proof that it exists). Only payments in confirmed (Merkle-checked) transactions move the derivation bound `H`, so a server cannot stretch the window towards far indices with invented unconfirmed payments. | [wallet.rs](src/wallet.rs) |
| Tip age | A sync fails when the tip header is older than `max_tip_age` (3 h by default, off on regtest), since the server may be behind or withholding blocks. | [wallet.rs](src/wallet.rs) |

A sync is all or nothing. On any error the previous snapshot stays, with its older `synced_at`. `Snapshot::chain_state` copies that time into the checker's `ChainState` (or 0 if the phone's window is wider than the one scanned), whose rules HOLD once it is more than 24 hours old, or one hour for a nonzero locktime (§5.5).

### What one server can still do

- **Omit transactions.** An inclusion proof shows a transaction is real, not that the list is complete. A hidden payment makes a coin unknown (the checker then needs `NON_WITNESS_UTXO`, or HOLDs) or an address look unused. The phone's own reservations (§5.3) cover the change and self addresses of payments it approved, until 30 days after they confirm; they do not cover receive addresses, addresses used before enrollment or outside the phone, or reservations already forgotten. Against reuse of those, only the owner's own server, or comparing several servers, helps. A hidden confirmed payment can lower `H`, which can only shrink the windows.
- **Mark addresses used with made-up unconfirmed payments**, for any script the phone queried, which includes the unused addresses inside the window. They never move `H`, but those addresses are no longer fresh, so a payment that uses one as change or a self address is REJECTed as an unknown output. That is a false alarm the owner sees, never a payment that goes through; the owner then switches servers. (Leaving unconfirmed payments out of `used` would trade this for possible reuse of an address that has a real pending payment.) Downloads cost at most `max_sync_bytes` a sync, and once the kept total would pass `max_kept_bytes` the sync fails (`TooMuchData`), so the phone holds instead of growing its store; the owner then switches servers.
- **Withhold the newest blocks**, up to the tip-age limit (3 h by default). This can make confirmations and median time past look lower, never higher, so timed holds still release late, not early. The sync still counts as fresh, so for up to that long a payment whose locktime is the real tip can HOLD, and recent payments can look unconfirmed.
- **Learn the owner's addresses.** Privacy needs the owner's own server or Tor. The integrity checks do not depend on the transport.

Running the owner's own server, or comparing two, removes the first two. That is not built here.

### Choices to review

- **Checkpoint.** `Checkpoint::default_for` pins the newest assumeutxo block hash in Bitcoin Core's `kernel/chainparams.cpp` (mainnet 965,000). The store starts at the beginning of that retarget period, so the first sync downloads up to about 2,100 headers. A wallet with history older than the store backfills headers below it by hash link, up to 105,120 per sync (about 8 MB); history from 2017 on mainnet takes about five syncs before the first one completes. A newer checkpoint does not help there. An app can call `ChainSource::backfill` at setup with the wallet's birth height, repeating it until it succeeds.
- **Signet** blocks are also signed by the signet challenge, which is not checked, so a signet source is protected only by signet's low proof of work. Testnet3 is not supported.
- **Header version floor** (`bad-version`) is not checked: it needs deployment heights and protects nothing the phone relies on.
- **Funding outputs** include outputs already spent: their amount and script are still true for that outpoint, and a fee bump spends the same coin again.
- **Unconfirmed transactions** count for `used` (so they are never reused as change) and have 0 confirmations in the snapshot, but `chain_state` leaves their confirmations out (unknown), since an unconfirmed claim is the server's word alone: a relative lock on such a coin is HOLD, not REJECT.
- **Storage.** `ChainSource::encode` and `decode` re-check the headers, every txid and every confirmed proof on load, and recompute address usage. `decode` takes the app's own network, checkpoint and enrollment and refuses a store made under any other. The snapshot records the window it scanned. `Snapshot::account` derives the whole window the phone asks for, so owner addresses are always known as the owner's, while `Snapshot::chain_state(window, …)` reports a window wider than the scanned one as never synced (the checker HOLDs). A wider window in `decode`'s config or through `ChainSource::set_window` also resets `synced_at` until a sync scans it. A failed sync keeps nothing, not even headers it linked below the store, so a server cannot grow the store with false heights; `ChainSource::backfill` to the owner's birth height is the way down. They cannot vouch for `synced_at` or unconfirmed transactions, so the app stores the bytes encrypted and authenticated under its keystore key, like the payee book (§4.2).
- **Transport.** [tcp.rs](src/tcp.rs) is plain TCP with a 4 MiB line limit and a timeout on connecting, on each write, and on each request from sending to the end of its reply (one deadline, so a server dripping bytes cannot stretch it), for the owner's own server or a platform Tor proxy. TLS comes from the platform (Android's TLS socket) through the same `Transport` trait, which keeps rustls, ring and webpki-roots (CDLA-Permissive-2.0, not in [deny.toml](../../deny.toml)) out of the crate.
- **Protocol.** The client asks for protocol 1.4 to 1.6 and uses the `blockchain.scripthash.*` methods that ElectrumX, Fulcrum and electrs serve. It reads both the 1.4 (`hex`) and 1.6 (`headers`) header replies, and history as a list or as `{"history": [...]}`.

## Modules

| Module | Contents |
| --- | --- |
| [u256.rs](src/u256.rs) | 256-bit targets: Core's compact encoding, the retarget multiply and divide, block work. |
| [header.rs](src/header.rs) | Header parsing and hashing, network parameters, `GetNextWorkRequired`, median time past, and every contextual header check. |
| [chain.rs](src/chain.rs) | The header store: checkpoint, initial download, backfill, sync with reorg by most work, encode and decode. |
| [merkle.rs](src/merkle.rs) | Electrum-style Merkle branches. |
| [source.rs](src/source.rs) | The `Source` trait (tip, headers, history, transaction, proof) and the errors. Any backend, such as the owner's own Bitcoin Core node, can implement it. |
| [electrum.rs](src/electrum.rs) | The Electrum JSON-RPC client over a line `Transport`. |
| [wallet.rs](src/wallet.rs) | The gap-limit scan, `Snapshot`, conversion to the checker's `ChainState` and `Account`, and `ChainSource`. |
| [tcp.rs](src/tcp.rs) | `std` feature: newline-delimited JSON over a TCP stream. |

The crate is `no_std` with `alloc` (the `std` feature, on by default, adds only the TCP transport) and forbids `unsafe`. Its dependencies are `aegis-check`, RustCrypto `sha2` and `serde_json` with `alloc`, all MIT or Apache-2.0.

## Tests

| Test | What it checks | Where the expected values come from |
| --- | --- | --- |
| [regtest.rs](tests/regtest.rs) | Initial download and sync against a fake server, with replies in both protocol shapes and with notifications in between. Used indices, `H` per chain, funding outputs, confirmations, tip, tip hash and median time past. A heavier fork (reorg that moves one payment back to the mempool and confirms another), and a lighter fork refused with the old state kept. Lying servers: an altered transaction, garbage bytes, a changed Merkle sibling or position, a height above the tip, heights hidden as unconfirmed, invented unconfirmed payments to every index past `H`, a 64-byte transaction, a bad nonce, wrong `bits`, a timestamp at the median time past, a timestamp three hours ahead, a broken link, a mismatched tip, a wrong checkpoint, a fork below the checkpoint, a malformed reply and a server error. History and tip-age limits. Store round trip and tampering. | [gen_regtest.py](tests/data/gen_regtest.py): its own secp256k1 and BIP32 (checked against the BIP84 vector), transactions, Merkle trees, mining from the real regtest genesis block and median time past. The Electrum script-hash example from the protocol documentation. |
| [pow.rs](tests/pow.rs) | Compact encoding, retargets (including the lower, upper, rounding and negative-timespan cases), the first-block-time window, testnet4's min-difficulty walk-back and BIP 94 retarget, median time past, the four genesis blocks and their proof of work, target limits, block work. Four Merkle proofs (first, second, middle and last of 1,557 transactions) in mainnet block 413567 under its real proof of work. | Bitcoin Core `arith_uint256_tests.cpp`, `pow_tests.cpp` and `chainparams.cpp`. Block 413567 from Core's `src/bench/data/block413567.raw`, extracted by [gen_block413567.py](tests/data/gen_block413567.py); the expected Merkle root is the one its miner put in the header. |
| [tcp.rs](tests/tcp.rs) | The handshake over a loopback socket, and the line limit. | Hand-written. |

Regenerate the fixtures with `python3 -I tests/data/gen_regtest.py > tests/data/regtest_server.json` (deterministic) and `python3 -I tests/data/gen_block413567.py block413567.raw > tests/data/block413567_proofs.json`.
