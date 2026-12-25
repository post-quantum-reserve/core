# Aegis payment arithmetic pilot

[Issue 219](https://github.com/post-quantum-reserve/core/issues/219) · Synthetic data only. No transaction parsing, device access, signatures or funds.

For an input of 200,000 satoshis, a payment of 50,000 and retained change of 149,000, the result is a debit of 51,000 and a fee of 1,000. Both limits pass at equality. Changing the recipient while keeping the amounts identical gives the **same** arithmetic result. This pilot cannot approve a payment.

## Two separate results

| Result | What Lean checks | What remains outside |
| --- | --- | --- |
| [Payment.lean](Payment.lean) · Aegis.exact and Aegis.boundaries | For all five UInt64 inputs, the guarded Lean calculation agrees with a natural-number reference. Invalid totals produce no result. Both inclusive limits and both amounts agree on valid totals. | Rust implementation of the caller, evidence, framing and missing facts |
| [Amounts.lean](Amounts.lean) · Aegis.amounts and Aegis.runImage | Under DeepMind's trusted AArch64 model, two SUB instructions and RET reach the link-register address, leave memory unchanged and return exact debit and fee for every valid input triple. The second theorem instantiates an executable image at 4096 and a return address of 8192. | Caller validation and limits, stack or operating-system integration, linking, loader, physical execution and whole-executable behavior |

The machine proof assumes input, payment and retained change in X0, X1 and X2. Payment plus change must fit inside the input in natural numbers. X0 and X1 return debit and fee. The internal Rust leaf uses wrapping subtraction and must never be used as a validator. The proof builds an execution trace under these conditions. It does not prove a complete program correct.

The [replay script](replay.sh) checks the Rust object symbol, length, executable section, absence of section relocations and exact little-endian bytes against the image declaration. This byte comparison is an external build check. The Lean kernel checks instruction decoding and transitions on the declared image. Review the specification, machine model, script, compiler output and test assumptions separately. The two proofs do not compose into a proof of the Rust caller.

## Review checks

- `Aegis.boundaries` fixes literal outcomes independently of the reference/implementation equivalence proof. It covers the example above, each limit failing alone, both failing, a zero-fee spend with payment plus change equal to the largest input, and a total of 2^64 against it. Changing both definitions to strict limits must fail this theorem.
- `Aegis.belowImage` checks, for any byte image the loader places at 4096, that every address below 4096 has a zero model byte and no permission. The loader checks the lower bound before natural-number subtraction, which would otherwise map those addresses onto the first image byte. The statement covers every image because the pilot image starts with byte 0, which would hide that mistake.
- The replay also audits two planted modules that the audit must reject. One fakes `#print axioms` output and tries to end the audit from an initializer. The other "proves" 1 = 2 with an `unsafe def` that calls itself.
- The replay clears inherited Lean search paths. For each named proof, [Audit.lean](Audit.lean) loads the compiled module in a separate Lean process, requires a theorem, and compares the exact set returned by `Lean.collectAxioms` against the expected set, as the G2 check in `lean/` does. Printed axiom lines are informational. Review the declaration list, toolchain and script as part of the trusted build. Axiom checks alone cannot establish that a statement captures the owner's intent.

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
