# Would Aegis prevent more Bitcoin payment mistakes?

**16 December 2026 · Research only.** The first useful outcome would be catching a wrong payment before a signature can leave the Trezor, while still letting correct payments through. Compare against both Trezor Suite Web and Sparrow Desktop with equal evidence. Neither a wallet ranking nor a verified handoff follows from these experiments.

[Protocol committed before trials](https://github.com/post-quantum-reserve/core/blob/3035ca6e4393bfd474d371102ed77b6fcea825b6/aegis/payments/experiments/protocol-v1.md) · [Sprint](https://github.com/post-quantum-reserve/core/issues/217) · [Independent review](https://github.com/post-quantum-reserve/core/issues/231)

| Question | Public result | Next decision |
| --- | --- | --- |
| Does the product help? | 76 author controls agree with the rubric. Zero paired operator observations. | Test whether automation improves on each wallet with the same record. |
| Does the modeled handoff fit firmware? | All six captured streams fail the old audit. Returned payments pass separate byte and signature checks. | Model the real conversation through the first possible signature release. |
| Can DeepMind's tools handle a loop? | Automatic translation certificate for a compiled 132-byte script comparison. | Prove its behavior against a reviewed contract before expanding. |
| Would the results survive an independent evaluation? | Candidate rules pinned and scorer tested. No independent approval or unseen cases. | Freeze assumptions and commit private cases under #231. |

## 1. Compare decisions before approval

Example in satoshis. An independently established input of 200,000 funds 50,000 to the intended recipient and 149,000 back to the owner. The fee is 1,000 and total debit is 51,000. Reducing change by one breaches both limits. Unknown ownership leaves debit unknown even when the fee is calculable. A known excess fee still requires rejection.

[Suite's signing payload](https://github.com/trezor/trezor-suite/blob/b2f49d8f523a786ec2155a137120d39070f3c990/suite-common/wallet-core/src/send/sendFormBitcoinThunks.ts#L394-L417) carries composed inputs and outputs. [Sparrow's send controller](https://github.com/sparrowwallet/sparrow/blob/8ac96d9822511b2b2e9e66203b495800b06a94c9/src/main/java/com/sparrowwallet/sparrow/wallet/SendController.java#L628-L649) uses fee and input selection information. These are source checkpoints. Screen contents, device prompts, operator decisions and build equivalence remain unobserved.

`controls.py` reads six fixture transactions, then varies facts and outputs in memory. Ten matches, 50 rejections and 16 holds met author expectations. This is a paper checklist encoded in Python. It assumes the original change script belongs to the owner and supplies explicit missing-evidence flags. It cannot establish ownership, validate arbitrary proposals, or independently recover intent. A diligent person with those facts can perform the same arithmetic. We have measured no incremental benefit.

Use [the protocol](protocol-v1.md) for order balancing and thresholds. Record five equivalent variants per matched set in [observations.csv](observations.csv). Use suite, suite-record, sparrow, sparrow-record and aegis. Use integers in satoshis or ? for unknown. Count seconds, omissions, interventions and disclosures under definitions agreed before testing. Use match, hold, reject or unsupported. Score with `python3 score.py observations.csv` after reveal. The scorer rejects incomplete groups and reports each operator and workflow separately. Inspect paired rows for repeatability, variant equivalence and harm. A valid-payment refusal is a cost. The scorer cannot establish independence or award a win.

## 2. Test actual Core firmware in isolation

[Model T T2T1 emulator 2.10.0](https://data.trezor.io/dev/firmware/releases/emulators-new/T2T1/trezor-emu-core-T2T1-v2.10.0), digest in protocol. Python trezorlib 0.20.2 drove local UDP with automatic debug confirmation. One fresh disposable profile covered both coin labels. A second fresh profile reproduced the counts and timing by message position. Only the first set is committed. All funding is synthetic with a fabricated ancestor. No chain access, physical device, user wallet or broadcast.

| Case per network | Funding index | Outputs in order | TxRequest count including finish | Nonempty chunk lengths in bytes |
| --- | --- | --- | --- | --- |
| 0 | 0 | recipient | 10 | 7, 42, 31, 111 |
| 1 | 0 | recipient, change 1/0 | 12 | 7, 42, 31, 31, 111 |
| 2 | 1 | change 1/7, recipient | 13 | 7, 42, 31, 31, 111 |

Regtest and Testnet gave the same pattern. The files preserve unmodified protobuf payloads of SignTx (15), TxRequest (21) and TxAck (22) in order, excluding framing, setup, button and debug traffic. The first request was `0800120208001a021a00`, including an empty serialized transaction field. Each final message carried a signature and transaction data. [Session.lean at #229](https://github.com/post-quantum-reserve/core/blob/11399eaa7dbfe4aa4f5720b9f6dbede311680825/aegis/payments/pilot/trezor/Session.lean) requires exactly `0803`. Using its completeness theorem, Lean rejected each recorded trace for **every** candidate table. This limits applicability of the model. It says nothing adverse about firmware correctness.

The independent code path in check.py reassembles chunks, checks the previous transaction hash and selected output, fee, recipient and exact witness-stripped transaction, then verifies the witness key hash and BIP143 SIGHASH_ALL signature with python-bitcoinlib and cryptography. All six passed. Increasing the previous amount by one invalidated all six signatures. This checks results after release. It cannot establish what a person saw, enforce a pre-sign decision, or validate every acknowledgement.

Next, bind the approved record, funding evidence, ownership and ordered transaction to every response that could lead to a signature. Track chunk accumulation, message presence, cancellation and interrupted sessions. Treat the earliest possible release as the deadline. Never infer universal timing from these one-input examples. Keep post-sign checking separate. A compromised host requires an independent observation and enforcement path.

## 3. Exercise the compiled-code proof pipeline

[DeepMind revision](https://github.com/google-deepmind/code-verification/tree/72cffaefbd014bdc9dea1765251eb851cf02914a/arm64-semantics) with Rust 1.90.0 and Lean 4.35.0. The caller supplies a readable buffer, its length, the offset of the script length byte and a readable 22-byte expectation. Return 2 for invalid bounds, length or witness prefix, 1 for a differing script and 0 for equality. The caller must establish offset provenance and intent. The routine does no transaction parsing.

AArch64 object symbol SHA-256 `6f9b9bcc12aaf357668d4f9110e736ca8103a7ab71678d1087b3d889cac586e0`. The 33 instructions include a loop and five byte-load sites. ProofLib V2 generated 427 lines (22,963 bytes). Lean and con-ron accepted the exported translation and width results (6,996 declarations including dependencies). Building arm64-decompile took about 74 seconds with dependencies available. Two warm replays took 20.5 and 21.1 seconds with about 1.95 GiB peak child RSS. These measurements exclude first-time ProofLib setup.

Unicorn matched 300 public expectations including all script positions, malformed lengths and bounds. Shortening the loop by one changed the digest and failed six final-byte cases. These executions are tests. The certificate checks decompilation of the extracted bytes. The remaining proof requires loop invariants, memory and ABI obligations, IRFnOk and functional refinement. Extraction, linking, the deployed executable, full parser and the wallet remain outside this result. Pause additional hand-written instruction proofs.

## 4. Independent evidence

The author committed the candidate protocol before the runs. All cases here are public development data. A separate evaluator must resolve ambiguities, approve the specification, pin comparable builds and create disjoint cases. Keep expected outcomes private. Commit the salted archive hash before trials, lock candidate and answer hashes before reveal and verify all three against exact files. Publish deviations and misses. A changed rule needs fresh cases. Two operators with at least 24 matched sets each are still outstanding. If the same checklist ties, preserve it and narrow the software claim.

## Replay from this directory

Use an isolated Python 3.12 environment with the direct versions in requirements.txt. Transitive packages are not locked. The first three commands only read local data.

```sh
python3 controls.py
python3 score.py
python3 emulator/check.py
```

For fresh captures use an isolated Linux x86_64 environment with glibc, SDL2 and SDL2_image, no attached device and loopback only. In a new empty directory put the pinned executable named T2.10.0 with execute permission and copies of capture.py and check.py. Run `python3 capture.py` then `python3 check.py`. Random profiles change keys and signatures. Never use these files with real funds.

To repeat the six Lean exclusions, run `python3 emulator/reject.py > CaptureCheck.lean`. In a separate checkout of #229 at the linked commit, compile its modules as in that revision's pilot/replay.sh and run `lean CaptureCheck.lean` with Session.olean and dependencies on LEAN_PATH. This optional cross-branch check depends on the draft.

For binary replay use the compiler, target standard library, Lean distribution and engine archive pins from [the pilot](../pilot/replay.sh). Preserve the sibling third_party/iris-lean-391b22c6 directory. Install Cargo, binutils and the Python dependencies. Set AEGIS_ENGINE to the absolute arm64-semantics directory. Allow a first build to obtain dependencies.

```sh
export AEGIS_ENGINE
export DECOMP="$AEGIS_ENGINE/tools/target/debug/arm64-decompile"
(cd "$AEGIS_ENGINE/tools" && CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$AEGIS_ENGINE/tools/target" cargo build --locked -p arm64-decompile)
bash binary/replay.sh
```
