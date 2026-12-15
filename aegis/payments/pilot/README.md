# Aegis payment arithmetic pilot

[Issue 219](https://github.com/post-quantum-reserve/core/issues/219) · Synthetic data only. No transaction parsing, device access, signatures or funds.

For an input of 200,000 satoshis, a payment of 50,000 and retained change of 149,000, the result is a debit of 51,000 and a fee of 1,000. Both limits pass at equality. Changing the recipient while keeping the amounts identical gives the **same** arithmetic result. This pilot cannot approve a payment.

## Two separate results

| Result | What Lean checks | What remains outside |
| --- | --- | --- |
| [Payment.lean](Payment.lean) · Aegis.exact | For all five UInt64 inputs, the guarded Lean calculation agrees with a natural-number reference. Invalid totals produce no result. Both inclusive limits and both amounts agree on valid totals. | Rust implementation of the caller, evidence, framing and missing facts |
| [Amounts.lean](Amounts.lean) · Aegis.amounts and Aegis.runImage | Under DeepMind's trusted AArch64 model, two SUB instructions and RET reach the link-register address, leave memory unchanged and return exact debit and fee for every valid input triple. The second theorem instantiates an executable image at 4096 and a return address of 8192. | Caller validation and limits, stack or operating-system integration, linking, loader, physical execution and whole-executable behavior |

The machine proof assumes input, payment and retained change in X0, X1 and X2. Payment plus change must fit inside the input in natural numbers. X0 and X1 return debit and fee. The internal Rust leaf uses wrapping subtraction and must never be used as a validator. The proof builds an execution trace under these conditions. It does not prove a complete program correct.

The [replay script](replay.sh) checks the Rust object symbol, length, executable section, absence of section relocations and exact little-endian bytes against the image declaration. This byte comparison is an external build check. The Lean kernel checks instruction decoding and transitions on the declared image. Review the specification, machine model, script, compiler output and test assumptions separately. The two proofs do not compose into a proof of the Rust caller.

## Rebuild in isolation

On Linux x86-64 with Bash, curl, sha256sum, tar, xz, zstd, Python 3, GNU binutils and a C linker, run from the repository root.

```bash
bash aegis/payments/pilot/replay.sh
```

The script uses a temporary directory and verifies pinned archives. It leaves Core's Lean and Rust versions alone. Set AEGIS_ARCHIVES to an absolute directory containing lean.tar.zst, engine.tar.gz and the three original Rust archives named in the script for an offline run. Do not silently update a digest if a hosted archive changes. Verify upstream provenance and contents first. Set TMPDIR to a filesystem with several GiB free.

- Lean 4.35.0 and Rust 1.90.0 are isolated pilot pins. Native Rust tests compare a separate u128 reference over 12 values in each of five fields (248,832 tuples per build). These finite tests do not prove native or cross-compiled caller behavior.
- The [DeepMind revision](https://github.com/google-deepmind/code-verification/tree/72cffaefbd014bdc9dea1765251eb851cf02914a) supplies the trusted ISA model. Use AEGIS_PROOFLIB=1 for an additional build and import of ProofLib.VDec.V2 with its Iris dependency. This slower tooling check is optional. The proof itself only imports Arm64.Trusted.ISA. No Signal proof build is needed.
- The workflow runs the small replay on relevant pull requests and offers the larger tooling check by manual dispatch once available on the default branch. Neither job independently approves a new specification.
- No upstream code is vendored. Review the [upstream license exceptions](https://github.com/google-deepmind/code-verification/blob/72cffaefbd014bdc9dea1765251eb851cf02914a/LICENSE) when changing dependencies. The workspace Cargo license audit covers workspace crates only.

## Remaining work

Have a second operator compare the statements and transitive definitions against an independently retained reference. Repeat with a different compiler, preserving the old result only for the original bytes. Extend the machine proof to include invalid totals, both limits and complete frame I/O. Separately bind a recipient to an independently recorded instruction before evaluating any user-facing payment claim.
