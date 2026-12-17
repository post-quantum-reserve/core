# Bitcoin payment checks on isolated regtest

[Payment sprint #217](https://github.com/post-quantum-reserve/core/issues/217) · [Host integration #227](https://github.com/post-quantum-reserve/core/issues/227)

The host evaluates an instruction before calling SignTx. After signing, it checks that the returned transaction spends exactly the approved inputs and pays exactly the ordered outputs, then verifies every witness signature before submitting the payment to the private node. No mainnet, user wallet, physical device or external node.

## Reproduce

Run `bash replay.sh` here with Python 3.12 and curl. This checks the committed recordings and negative controls. For completely offline replay set AEGIS_CACHE to an absolute directory containing embit-0.8.0.tar.gz. Otherwise the script fetches the pinned source archive from PyPI.

For fresh confirmations on disposable Linux x86_64 with glibc, SDL2, SDL2_image, tar and sha256sum, supply an independently obtained [T2T1 2.10.0](https://data.trezor.io/dev/firmware/releases/emulators-new/T2T1/trezor-emu-core-T2T1-v2.10.0) test target.

```sh
EMULATOR=/absolute/path/to/T2.10.0 bash replay.sh
```

The live run checks the emulator digest and fetches and checks [Core 29.0](https://bitcoincore.org/bin/bitcoin-core-29.0/) unless the cache also supplies bitcoin-29.0-x86_64-linux-gnu.tar.gz. Use an isolated host without devices or other listeners on 28443 and 23941–23943. Each case uses a temporary profile, synthetic account, automated debug confirmation and private regtest chain on loopback with peer networking disabled. AEGIS_OUTPUT may name an unused absolute directory for one.json, two.json and three.json. Fresh hashes and signatures vary.

## Dependencies and provenance

[dependency.py](dependency.py) checks the reviewed MIT notice, archive digest, allowlist and absence of declared runtime dependencies. The isolated interpreter loads only the selected Python sources of embit 0.8.0 and skips site packages, build hooks and bundled native backends. This experiment trusts Python, the host and those sources. The pure Python backend is for public fixture verification and synthetic tests only.

Existing recordings were made with tooling that imported trezor and python-bitcoinlib. Neither package is required now. The optional firmware emulator is a separate interoperability target. We neither import nor distribute it. Its own terms still apply. This design proposes no license exception.

The Trezor wire code, meaning the narrow packet-framing and message-table codec in [wire.py](wire.py), the wire handling in [adapter.py](adapter.py) (`table`, `Exchange`, `sign`, `check`) and the optional external-process harness in [emulator.py](emulator.py), is isolated test tooling. `wire.py` itself uses only Python 3.12's standard library. `adapter.py` and `emulator.py` also use the reviewed embit 0.8.0 sources above, for transaction parsing, hashing, network constants and the emulator's BIP39 test mnemonic. Beyond that the code relies only on the protobuf and 64-byte `?##` HIDv1 wire formats, public [2.10.0 message IDs and field numbers](https://github.com/trezor/trezor-firmware/tree/core/v2.10.0/common/protob), the emulator binary's documented launch flags, environment variables and loopback UDP ports (`23941` and `23942`), and the host bytes in `one.json`, `fixture.json` and `three.json`, which `adapter.check` matches byte for byte. It is not a clean-room implementation: the brief for the `5a23600` rebuild is not available, and `build_tx_table` follows the earlier `adapter.table`. [PROVENANCE.md](PROVENANCE.md) gives the full record and the maintainer's signed Constitution §3.1 determination and its Amendment 1. Product code must not import or copy these files.

## The checked boundary

[verify.py](verify.py) takes plain transaction bytes. Its two functions have no transport dependency. A later PSBT reader would need to extract and validate the same inputs.

* `pre_sign(instruction, descriptor, previous, unsigned)` returns match with immutable approved bytes, fee and debit, hold for missing evidence or reject for conflicting data. Only match may proceed. The instruction fixes the network, account, recipient script, amount in satoshis, inclusive fee and debit caps, change index and ordered outpoints with full paths. Previous transaction bytes are keyed by raw txid in wire order. The record stores human-readable txid hex. The selected output's script and value come from the hash-checked previous transaction.
* The supported descriptors are exactly the checksummed external and internal wpkh ranges for one Regtest BIP84 account tpub at m/84'/1'/0'. The validator checks both descriptors and derives all funding scripts and the change script offline with embit. During live replay Core validates the descriptors and derives addresses independently of the emulator. The last two indices may refer to an external or previous internal output. The account origin above the exported key is assumed.
* `pre_sign` checks the unsigned profile before reading the instruction, so a definite violation in the proposal is a reject even when evidence is missing.
* The unsigned profile requires version 2, locktime zero, final sequences, empty scriptSigs, no witness, one to three distinct inputs and exactly one payment plus one change output in either order. Fee is input total minus output total. Debit is input total minus owned change. The chosen output order is frozen at match.
* `post_sign(approved, previous, signed)` checks exact witness-stripped identity, previous hashes and selected outputs, compressed public keys and each BIP143 SIGHASH_ALL signature. Version, sequence and locktime are already bound by byte identity. It cannot stop use of a signature already released.

[run.py](run.py) creates synthetic instructions and funds, runs the checks around the emulator and verifies mempool acceptance, confirmation and inclusion. [adapter.py](adapter.py) re-evaluates `pre_sign` inside `sign()` before opening `SignTx` and checks recorded messages and result chunks separately. Every recorded host packet must equal the framing of its decoded message, padding included. `sign()` supports inputs from one funding transaction only, matching the recordings, and refuses a multi-parent proposal before contacting the device even though `pre_sign` can match one. The adapter is outside the checked core. No firmware protocol theorem is assumed.

## Public observations

Request numbers include TXFINISHED. Paths below omit the account prefix.

| Capture | Input paths | Requests | Signature positions |
| --- | --- | ---: | --- |
| [One](one.json) | 0/12 | 14 | 14 |
| [Two](fixture.json) | 0/0, 0/1 | 25 | 24, 25 |
| [Three](three.json) | 0/7, 1/0, 0/3 | 38 | 36, 37, 38 |

The original two-input [recording](https://github.com/post-quantum-reserve/core/blob/bccd6738283dd4e1cc33a04b1b0887047dd398ef/aegis/payments/experiments/regtest/fixture.json) has added instruction and descriptor metadata reconstructed from the original test settings. Its packets and transaction bytes are unchanged. The three-input test spends a funded internal-branch output. Its path alone cannot establish how an earlier payment was authorized.

These are observations on one emulator build. The normal-channel recordings include packet framing, prompts, acknowledgements and serialized results. They exclude debugging, initialization and RPC credentials. Prompt names and ordering do not establish screen contents or human consent. The offline inclusion check binds the txid to a recorded two-leaf block header. Live Core establishes confirmation in the isolated chain.

The instruction, funding facts and account are explicit test inputs in one process. There is no independent authentication, protection against a compromised adapter, durable change reservation, proof of chain history, verified production executable or measured advantage over Suite or Sparrow. The post-sign gate governs only this host's broadcast.

## Regression coverage

The required repository Python test job discovers `scripts/test_aegis_regtest.py` without third-party packages. It exercises the same decision, change identification and limit checks used by the host. It does not install the wallet dependencies. Run the separate replay above for descriptor derivation, parsing, signatures, session checks and live confirmations. The lesson entries L-261215-aln6 and L-261215-stfm track those boundaries.

The same job discovers [dependency checks](../../../../scripts/test_aegis_dependencies.py) for static imports and the exact manifest (L-261215-enhj). Dynamic loading, external executables and the archive itself require separate review or replay. The same file checks that no Python file outside the harness imports or names the Trezor wire code. It fails closed on unparseable files and on any file outside the harness that imports a module loader (`importlib`, `runpy`) or uses `exec`, `eval`, `compile` or `__import__`. It exempts only its own two test files, plus `scripts/repo_lint.py`'s fixed-path loader. It cannot detect copied code or deliberate obfuscation, so the PROVENANCE.md no-copy rule still rests on review.
