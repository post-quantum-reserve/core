# Specification: AArch64 Machine-Code & Effect-Trace Binary Verification Profile

- **Status:** Draft Specification for Independent Review (`AGENTS.md` §1.7) — Off-Consensus Feasibility & Sovereign Release Profile
- **Linked Issues & Context:** [`#195`](https://github.com/post-quantum-reserve/core/issues/195), [`#190`](https://github.com/post-quantum-reserve/core/issues/190), [`#165`](https://github.com/post-quantum-reserve/core/issues/165), [`#183`](https://github.com/post-quantum-reserve/core/issues/183), and Continuon Aegis `V5` ([`PR #199`](https://github.com/post-quantum-reserve/core/pull/199)); companions: [`comparator-and-closure-verification.md`](./comparator-and-closure-verification.md) and [`symbolic-authority-and-vault-traces.md`](./symbolic-authority-and-vault-traces.md)
- **Governance Anchor:** [`CONSTITUTION.md`](../../CONSTITUTION.md) §§2.2, 3.1–3.3 and [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §§3, 8. Pre-launch: no coin exists yet. This profile introduces **no** new wire field, **no** Testnet v0 consensus admission gate, and **no** dependency on proprietary proving services.

---

## 1. Purpose & Architectural Scope

Source-level verification tools (`Charon + Aeneas`, Kani, and Rust ↔ Lean differential vectors) remain the primary path for protocol rules under [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8, but every source-level guarantee implicitly trusts `rustc`, LLVM optimization passes, linker behavior, and an idealized model of Rust's operational semantics. For a protocol that becomes **ossified after launch** ([`CONSTITUTION.md`](../../CONSTITUTION.md) §1.3), and for offline custody/recovery decision readers that a successor must trust after the original vendor disappears ([`#165`](https://github.com/post-quantum-reserve/core/issues/165), [`#183`](https://github.com/post-quantum-reserve/core/issues/183)), a compiler miscompilation or runtime memory/syscall defect can silently invalidate a source-level theorem.

This specification defines a disciplined, reusable engineering profile—leveraging the `Apache-2.0` [`arm64-semantics`](https://github.com/google-deepmind/code-verification/tree/main/arm64-semantics) (`v0.80.0`) ISA semantics, pre-verified static runtime libraries (`VerifiedLibraries`), decompilation certificates (`ProofLib V2`), and effect-trace separation logic (`ProofLib/Effects`)—for verifying **small, single-threaded, offline static AArch64 Linux executables** down to raw loaded ELF bytes (`ElfRunsTo`).

### Evidence from the [payment pilot #221](https://github.com/post-quantum-reserve/core/pull/221) at 94bd593

The first payment result is a **routine proof**, below the whole-process B1 target. Lean checks a natural-number reference against a guarded UInt64 model, including invalid totals and both limits. Separately, under DeepMind's AArch64 ISA, Aegis.runImage constructs a loaded image for every valid input triple and proves a returning execution with the exact debit and fee and unchanged memory. A build script compares the Rust object symbol with those 12 bytes. Rust 1.90 and 1.91 produced the same routine bytes in local checks, while the complete objects differed.

Retain the assumption that payment plus retained change fits the input until the caller is proved. Next cover that guard, both inclusive caps and errors in compiled code, then bounded frame I/O in a pinned static ELF. Record the digest and scope at every step. No full ELF, B1–B4 completion, Trezor comparison or signing assurance follows from the routine. Keep the treasury profile below separate from the single-payment track in [#217](https://github.com/post-quantum-reserve/core/issues/217). Full Signal replay is optional.

### 1.1 Eligible vs. Excluded Targets

Because `arm64-semantics v0.80.0` models a single-threaded, statically linked user-mode AArch64 Linux process (476 instructions, 32 syscalls, local file/stream I/O, synchronous `SIGABRT`, and finite physical memory) and intentionally excludes threads, sockets, dynamic linking, and `vDSO`:

| Target Class | Eligible Under This Profile? | Rationale |
| --- | --- | --- |
| **Pilot 1 (`#195`):** Standalone division-free emission schedule checker + height-`6,253` 1-atom shifted comparison binary | **Yes (Slice 0 Gate)** | Small, bounded 64/128-bit integer arithmetic CLI; tests end-to-end binary proof, checked binary disproof, and compiler-upgrade repair cost before wider adoption. |
| **Pilot 2 (`PR #199` `V5`):** Continuon Aegis `v0.1` offline read-only payment & handover verifier (`aegis-verify.elf`) | **Yes (Primary Product Fit)** | Single-threaded, keyless, offline CLI consuming bounded (`≤ 64 KiB`) local files, `SHA-256` digests, and `≤ 16` live orders (`≤ 65,536` subsets) with guaranteed termination. |
| **Pilot 3 (Optional Pre-Mainnet):** Stateless Tier-1 consensus micro-kernel (`pqr-consensus-cli.elf`) & offline hash-based signature (`SLH-DSA-128s`) CLI signer | **Conditional on Pilot 1 Pass** | Wraps pure `#![forbid(unsafe_code)]` [`crates/core-types`](../../crates/core-types) behind [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §3's two-zone firewall without pulling async P2P or `redb` into the binary TCB. |
| **Full Node (`crates/node`):** Multi-threaded async P2P relay, `redb` mmap storage, RPC server | **No (Explicitly Out of Scope)** | Relies on threads, network sockets, and OS scheduling unmodeled by `ElfRunsTo`. Covered by [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8 source proofs, KATs, differential tests, and release fuzzing. |

---

## 2. Gate G0 Licensing & Subtree Hygiene Mandate

Before importing any external verification component into a standalone binary-verification workspace or submodule, the following **hard Gate `G0` isolation rules** ([`deny.toml`](../../deny.toml)) MUST be enforced mechanically:

1. **Permitted Subtrees (`Apache-2.0` / `MIT` Only):** Only the `Apache-2.0`-licensed `arm64-semantics/` engine (`Arm64`, `ProofLib`, `VerifiedLibraries`, `tools/`) and `comparator/` scripts—plus `MIT`-licensed `musl 1.2.5` and Rust standard-library shims—may be vendored or referenced.
2. **Strict Copyleft Quarantine:** Never vendor, copy, or submodule `third_party/libsignal/**` (`AGPL-3.0-only`) from `google-deepmind/code-verification`. Any reference to bug-injection methodology MUST clean-room re-implement the `Apache-2.0` `BugInjection/Framework/` pattern against our own `MIT OR Apache-2.0` fixtures.
3. **GMP Test-Harness Isolation:** The optional `sail-aarch64` C differential-test wrapper links against `libgmp` (LGPLv3+/GPLv2+). `sail-aarch64` MUST never enter the repository's `Cargo.toml` workspace graph or shipped developer binaries; if ISA differential tests are run externally in an ephemeral audit container, keep them strictly outside [`Cargo.lock`](../../Cargo.lock).

---

## 3. Two-Track Pre-Verified Runtime & Build Architecture

To avoid wasting millions of proof lines re-verifying `libc` startup, `malloc`, `memcpy`, and standard I/O on every binary, eligible executables MUST use one of two pre-verified static linking tracks from `VerifiedLibraries` (`Arm64 < ProofLib < VerifiedLibraries < TargetCampaign`):

| Track | Pre-Verified Runtime Base | When to Use | Safety & FFI Boundary |
| --- | --- | --- | --- |
| **Track A (Primary — Pure Safe Rust)** | `VerifiedLibraries.{MuslRust, Mallocng, RustStd}` (`_start → __init_libc → lang_start_internal → main → exit_group` + `mallocng` heap) | **`aegis-verify.elf` (`V5`)** and any `#![forbid(unsafe_code)]` Rust CLI reading local files / `stdin` and emitting structured reports | **Zero C wrapper, zero `unsafe` FFI** in application crates (mirrors `CaseStudies/Hashbrown`). |
| **Track B (Micro-Codec / C Harness)** | `VerifiedLibraries.FrcCli` (`frc_codec` / `frc_cli_run_subcmds` + `frc_cmd_dispatch` + `Mallocng`, discharging `ElfRunsTo` via `frc_c_codec_stmt` / `frc_c_subcmds_stmt`) | Minimal fixed-frame arithmetic or wire-codec conformance harnesses (e.g., an optional C/no-std baseline in [`#195`](https://github.com/post-quantum-reserve/core/issues/195)) | Requires an auditable `extern "C"` ABI boundary if calling Rust; forbidden inside `#![forbid(unsafe_code)]` consensus crates. |

### 3.1 Reproducible Stock-Compiler Pinning & Linker Guards

Every verified binary campaign MUST commit a deterministic build manifest recording:
1. Exact `rustc` version, host/target triple (`aarch64-unknown-linux-musl`), `Cargo.lock` SHA-256, and stock `rust-lld` version.
2. Verification-compatible flags: `-ffunction-sections -fdata-sections` and linker flags `--no-relax --build-id=none` (deterministic static `ET_EXEC` ELF64 image with zero external trap stubs and zero dynamic relocations).
3. **`RELA` Relocation & Note-Section Guard:** Because `rust-obj2lean` currently has known upstream issues on implicit `SHT_REL` addends (`code-verification#8`), build scripts MUST assert that all emitted `.o` objects use explicit `SHT_RELA` relocations only (`readelf -S`), and strip or skip non-code `.note.gnu.property` loader metadata cleanly.
4. **Pinned Execution Environment:** Every theorem statement MUST explicitly disclose the assumed Linux auxiliary vector (`AT_HWCAP`, `AT_HWCAP2 = 0`, `AT_RANDOM = 0^16`), stack size (e.g., `8 MiB`), physical heap budget, and open file descriptors (`stdin`, `stdout`, `stderr`, plus named read-only local directory entries where applicable).

---

## 4. Untrusted Lifting Pipeline & Four-Property Verification Contract

### 4.1 Keeping Binary Translation Outside the TCB

Headline binary theorems MUST be stated directly over raw SHA-256-pinned ELF bytes (`def targetElfBytes : List (BitVec 8)` loaded via `file_bytes%` and checked against `ElfRunsTo`) so **zero generated `CodeAtom` or decompiler files appear in the theorem's transitive definition closure**:

1. **Object Extraction (`rust-obj2lean`):** Extracts per-function `CodeAtom` / `ObjDataAtom` modules and `PT_LOAD` slice placement witnesses (`by decide`).
2. **Kernel-Certified IR Decompilation (`arm64-decompile --v2`):** Lifts `CodeAtom`s and DWARF5 layouts into `ProofLib.VDec.V2` `IRFn` modules with **kernel-checked `decide +kernel` translation equivalence certificates** (never unverified decompiler trust).
3. **Proof-Producing BitVector SMT (`bv-smt`):** Discharges fixed-width `BitVec` (`u64`/`u128`/`u256`), carry-chain, and pointer-bounds obligations by emitting **kernel-checked Lean proof terms** under `std3`—preserving [`#83`](https://github.com/post-quantum-reserve/core/issues/83)'s strict ban on `bv_decide` and `native_decide` in committed proofs.

### 4.2 Required Machine-Code Guarantees (`B1`–`B4`)

Every binary verification campaign MUST report `checked proof`, `checked disproof`, or `inconclusive` separately for each applicable guarantee below:

| ID | Property Over `targetElfBytes` | Formal Mechanism (`arm64-semantics v0.80.0`) | Real-World Bug Class Eliminated |
| --- | --- | --- | --- |
| **`B1` · Functional Refinement & Totality** | For every input within declared byte bounds, `ElfRunsTo` terminates normally (zero faults, zero unmapped accesses, zero unhandled `SIGABRT` on valid inputs) and its exit code + `stdout` / output files refine the locked pure-Lean specification in **both** acceptance (`exit = 0`) and rejection (`exit = 1` / `UNKNOWN`) directions. | `Arm64.Process.ElfRunsTo` + `VerifiedLibraries` adequacy bridge | Compiler miscompilations, integer overflow wraparounds, release/debug divergences, non-canonical parser accepts, and pre-abort `stdout` false-positive leaks (`Synthetic/Bug17`). |
| **`B2` · Syscall-Trace Airgap Isolation** | Across **all** input byte sequences (including malformed or adversarial inputs), the projected syscall trace `syscallTrace eff` uses only `{read, write, writev, mmap, mprotect, munmap, mremap, brk, getauxval/rt_sigprocmask, exit_group}` plus read-only local file access limited to the declared evidence directory: `openat` with `O_RDONLY` whose kernel-resolved path lies inside it (relative to a directory fd opened with `O_DIRECTORY | O_NOFOLLOW`, with no `..` component and no symlink traversal, as with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), `newfstatat`/`fstat`, `lseek`/`pread64`, `getdents64` on that directory, and `close`. `write`/`writev` go only to `stdout` and `stderr`. There are **zero** `socket`, `connect`, `sendto`, `execve` or `fork` calls, and no file opens outside that directory or with write flags. | `AtomSep.Effects.ElfSyscallEquiv` (`syscOnlyCtx`) | Supply-chain or dependency backdoors attempting network exfiltration, subprocess execution, or reading private key files outside the explicit evidence directory (enforces Aegis `Verify`'s offline/keyless rule at machine-code level). |
| **`B3` · Deterministic Physical Memory Bound** | Across all in-bound inputs (e.g., `≤ 64 KiB` PSBTs and `≤ 16` live orders = `65,536` subsets), total memory allocation/access satisfies `memAccessBytes eff ≤ B_max` and `oom := False` under the declared physical RAM budget (e.g., `≤ 32 MiB`). | `AtomSep.Effects` (`memOnlyCtx`, `memCredits`, `memBoundCap`) | Heap-exhaustion / `SIGABRT` OOM crashes on memory-constrained air-gapped recovery hardware. |
| **`B4` · Architectural Constant-Time Execution *(Secret-Bearing Binaries Only)*** | *Not required for keyless read-only binaries (`#195`, Aegis `Verify` v0.1).* Required for any future binary handling secret signing keys (e.g., offline `SLH-DSA-128s` signer or Aegis `Guard`): under `PSTATE.DIT = 1`, instruction trace, branch conditions, and memory addresses depend solely on public inputs (`∀ pub, ∃ ctDelta, ∀ sec`). | `AtomSep.Effects.ElfConstantTime` (`ctModeCtx`, `ditOwn`, `CtFnSpecAt`) | Timing, branch-predictor, and cache-address side-channel leakage of secret keys during signing. |

---

## 5. Paired Mutant Disproof, Compiler-Upgrade Drill & Kill-Gate

### 5.1 Mandatory Paired Real-ELF Disproof & Hardware Differential Check
1. **Real-ELF Mutant Disproof:** Every `B1` binary proof MUST be accompanied by at least one **patched mutant binary** (`mutantElfBytes`, built with the identical compiler/linker flags) and a `0 sorry` kernel-checked theorem `theorem mutant_refuted : ¬ TargetBinarySpec mutantElfBytes` (plus a `NonVacuity` witness):
   - For [`#195`](https://github.com/post-quantum-reserve/core/issues/195): the comparison binary whose cumulative `scheduledSupplyAfter(6,253)` is `4,981,424,880,304` instead of `4,981,424,880,303` atoms (one atom more) and equals the locked schedule at every other height, so the subsidy differs by one atom at heights `6,253` and `6,254`.
   - For `aegis-verify.elf`: mutant binaries encoding at least three critical traps (e.g., subtracting candidate debit from unconditional maximum on Case B; crediting non-owner change on Case D; printing `MATCH` to `stdout` before aborting).
2. **Real-Hardware / QEMU Differential Sanity Run:** Because `Arm64/Trusted` is an unprovable hardware/OS model (`code-verification#4`), every pinned ELF MUST execute its positive, negative, and boundary test corpus natively on real AArch64 Linux (or `qemu-aarch64`) and confirm 100% byte-identical exit codes and `stdout` against the Lean process model.

### 5.2 Second-Operator Compiler-Change Experiment & Explicit Kill-Gate (`#195`)
Before expanding binary verification beyond Slice 0 ([`#195`](https://github.com/post-quantum-reserve/core/issues/195)) and `aegis-verify.elf` (`V5`):
1. **Compiler Upgrade Test:** Upgrade `rustc` by at least one minor release (or toggle optimization level `-O2` → `-O3`), rebuild the binary (`newElfBytes`), and measure: (a) fraction of `ProofLib V2` proofs that replay unchanged via `arm64-decompile --v2` regeneration, (b) wall-clock and token/human hours required to repair broken proofs, and (c) peak RAM and `con-ron --verified` replay latency.
2. **Blind Second-Operator Replay:** Hand a separate operator only the frozen `ComparatorChallenge` spec, source, `translation.toml`, pinned toolchain manifest, and proof export—with **zero** access to the originating AI session or network—and require byte-identical ELF reconstruction plus green multi-kernel replay.
3. **Kill / Scope-Freeze Rule:** If repairing a routine 500-line Rust binary after a minor `rustc` update exceeds **24 hours of automated agent repair + 2 hours of human review**, or if multi-kernel replay of a single standalone utility exceeds **30 minutes / 16 GiB RAM**, freeze binary verification strictly to **pinned, long-lived air-gapped recovery capsules (`aegis-verify.elf`)** and keep consensus crates on source-level `Charon + Aeneas` (`#80`/`#113`), Kani (`#84`/`#173`), and differential vectors (`ARCHITECTURE.md` §8).

---

*Assisted-by: Google Antigravity (Gemini)*
