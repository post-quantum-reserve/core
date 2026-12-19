# A bounded payment guard on two AArch64 images

[#223](https://github.com/post-quantum-reserve/core/issues/223) · [Replay instructions](../README.md#rebuild-in-isolation)

For any five unsigned 64-bit words, each image admits a bounded execution returning the [natural-number status](Reference.lean). No precondition on the sum. The observable is one status word. **Zero means neither budget was exceeded.** A and D return zero despite requiring opposite payment decisions.

| X0 on return | Meaning |
| --- | --- |
| 4 | Payment plus change exceeds input. Discard the entire result before interpreting bits. |
| 0–3 | Bit 0 means fee exceeds its cap. Bit 1 means debit exceeds its cap. Equality passes. |

X0 through X4 on entry are verified input I, payment P, established retained change C, fee cap F and debit cap D, all in satoshis. Unknown values are outside this interface. Supply zero change only for established absence. For valid totals the reference computes fee as I − (P + C) and debit as P + fee. The implementation subtracts C first. Reading amounts out of temporary registers is outside the contract. With missing ownership, the caller still owes a separate known-fee check.

## Coverage and limits

[guard.rs](guard.rs) compiled as an optimized library object for aarch64-unknown-linux-gnu. Each linked source below contains its full 56-byte image and fourteen kernel-checked fetch/decode lemmas. The range is [4096, 4152) with execute and read permission. X30 is 8192. Other registers start at zero, with model defaults for other fields. The final PC is 8192 with running status and identical memory. No subsequent instruction is required at that address.

| Image | Condition | Instruction offsets from entry in execution order | Steps |
| --- | --- | --- | --- |
| [1.90.0](Guard.lean) | C > I | 0, 4, 8, 12 | 4 |
| 1.90.0 | C ≤ I and P > I − C | 0, 4, 16, 20, 24, 28 | 6 |
| 1.90.0 | Valid, all four flag combinations | 0, 4, 16, 20, 32, 36, 40, 44, 48, 52 | 10 |
| [1.91.0](Upgrade.lean) | All inputs | Every four bytes from 0 through 52 | 14 |

The first proof constructs each path and exposes a bound of ten. The second uses conditional selects including on invalid totals, so intermediate word arithmetic can wrap. The proof checks the final override. No calls, stack accesses or stores occur in these traces. No guarantee about physical timing, arbitrary initial states, other final registers, ABI integration, process termination, linked ELF, loading or frame I/O. This is an existence result in the pinned Step relation. No claim about all possible executions beyond those traces.

[Witness.lean](Witness.lean) instantiates both loaded states for equality, each cap exceeded alone, both exceeded, C > I and maximum P plus one with maximum I. A strict policy returns 3 instead of 0 at equality. Native tests use u128 sums over 248,832 tuples per compiler and optimization level. [check.py](check.py) compares the object section and symbol against the source declaration externally. Separately inspect the build, byte extraction and Lean definitions.

## Replay and independent review

The script checks axiom lists, exports both machine theorems and their joint witnesses, and runs leanchecker and con-ron in verified mode. The status export is pinned across all four modules. A negative control keeps a reflexive probe theorem identical and edits the inclusive fee rule. Both probe proofs must check and the edited status export must differ. This tests definition drift under an unchanged theorem name. It does not validate the machine theorem's statement.

The default digest was measured by the proof author. A second operator should supply AEGIS_STATUS_SHA256 from a separately retained, reviewed export using the pinned toolchain and compare the complete machine statements, state predicates, ISA dependencies and image declarations independently. Review the script before use. The in-tree pin can change with the solution. There was no independent pre-proof freeze. Require a fresh held-out challenge before crediting independent generation.

Two local offline replays with cached pinned archives took about 181 and 170 seconds, including the original arithmetic pilot and engine build. Maximum child RSS was about 754 MiB on Linux x86-64, not an aggregate memory bound. Human effort and spend were unmetered. The toolchain, Lean export, checkers, ISA semantics and human interpretation remain assumptions. No proof covers the user interface, source of the five values, recipient, signature, hardware or comparison with Suite.
