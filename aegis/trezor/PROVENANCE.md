# Trezor product codec: provenance record

This is the record for `aegis-trezor`, the codec that ships in the Aegis app. The test harness has [its own record](../payments/experiments/regtest/PROVENANCE.md), and its code must not be used here.

## Rule

Constitution §3.1 allows only permissively licensed code and requires anything inspired by copyleft work to be written fresh from a behavioural specification. Trezor's message definitions (`common/`) and Python client are LGPL, and its firmware is GPL. None of that text may be copied, translated or generated into this repository.

## The brief

[BRIEF.md](BRIEF.md) must be on `main` before any codec code is written. Its author read the LGPL and GPL files listed in its Sources section, plus this repository's recordings. It restates interface facts (message numbers, field numbers, enum values and formats) in our own words and tables. It contains no source text from those files. It is **not** a claim that its author had no exposure to them.

| Item | Written by | Date |
| --- | --- | --- |
| Brief, first version | Claude Code (Claude Opus 5.6) | 2026-12-22 |
| Backup check (§8), same session | Claude Code (Claude Opus 5.6) | 2026-12-22 |
| Missing fields, prompt limits, enrollment order, emulator facts, same session | Claude Code (Claude Opus 5.6) | 2026-12-23 |
| Fingerprint byte order and integer sizes (§5), same session, asked for by the implementation session | Claude Code (Claude Opus 5.6) | 2026-12-23 |
| A Trezor plugged in while locked (§§2, 5) and addresses on two pages (§6), same session, for the Android app. The emulator observations come from the author of #449, who has read parts of `trezorlib`. | Claude Code (Claude Opus 5.6) | 2026-12-23 |
| A Failure in answer to Initialize (§5), a backup check left open (§8) and the test program's directory in the list of files not to open, same session. Observed by the author of #449. | Claude Code (Claude Opus 5.6) | 2026-12-23 |
| The same rule made exact (code 19 after another Failure, a malformed Failure, repeated Features), and what Failure code 4 says about a backup check (§§5, 8), same session, asked for by the implementation session | Claude Code (Claude Opus 5.6) | 2026-12-23 |

The brief's author must not write the codec.

## Implementation sessions

Each entry records the date, commit, tool, exact model, session ID and everything the session was given to read.

### 1. First version of `crates/aegis-trezor`

| | |
| --- | --- |
| Date | 23 December 2026 |
| Starting commit | `6fb7e43` on `main`, brought up to `36f4056` for the amended brief. The work is the commits of the pull request that adds this entry. |
| Tool and model | Claude Code (Claude Opus 5.6) |
| Session | `session_012Ev8jssNd9t2XjY6m8UHF5`, a fresh session that did not write the brief |

**Read:** the brief and this record; `one.json`, `fixture.json` and `three.json`, decoded with a throwaway script written from the brief; the [regtest harness README](../payments/experiments/regtest/README.md); parts of the [phone-verifier specification](../phone-verifier.md) and the [roadmap](../roadmap.md); `AGENTS.md`, `CONSTITUTION.md`, parts of `LESSONS.md` and its entries, and one repository skill; source and tests of `aegis-check`; the README of `aegis-qr`; two reviews of #409 ([one](https://github.com/post-quantum-reserve/core/pull/409#pullrequestreview-6472408497) before `a88303b`, [one](https://github.com/post-quantum-reserve/core/pull/409#pullrequestreview-6472775906) of the final head); and the project's private notes on working rules.

**Not opened or searched for:** Trezor's source code, `.proto` files, `trezorlib`, or any library or article that reproduces them; this repository's `wire.py`, `adapter.py` and `emulator.py`; and the harness's own provenance record.

**Seen without asking.** Two private project notes that this session was told not to read were put into its context automatically, after it had read the brief and before it wrote any code. One is the plan for Trezor support in version 1: product decisions, licence findings, the state of this work, and a few protocol facts learned from Trezor's source. The other describes an experiment with Aegis code inside Trezor's GPL firmware: results, memory sizes, and some details of how that firmware works inside. Neither contains copied source code. The session used nothing from them in the crate.

**What this cannot show.** The model's training data may include public Trezor code, and a session cannot inspect or rule that out. What can be checked is that each interface fact in the crate has a source in the brief. One was missing at first, the byte order of the master fingerprint. The session asked for it, wrote a guess marked as an assumption, and settled it from the amended brief (`36f4056`), not from a message.

### 2. USB transport and enrollment in the Android app

This is not a change to `crates/aegis-trezor`. It is the code around it: `crates/aegis-jni/src/trezor.rs`, the app's `TrezorUsb.kt`, `TrezorRun.kt` and `TrezorScreen.kt`, and a software Trezor for the tests (`SoftTrezor.kt`).

| | |
| --- | --- |
| Date | 23 December 2026 |
| Starting commit | `7e05eee` on `main`, brought up to `0c185ba`. The work is the commits of the pull request that adds this entry. |
| Tool and model | Claude Code (Claude Opus 5.6) |
| Session | `session_012Ev8jv6d9Cre91yDsdPCeY`, a fresh session that wrote neither the brief nor the crate |

**Read:** the brief and this record; `aegis-trezor`, its tests and README; the phone-verifier specification and the roadmap; the app, its bridge and their tests; Android's own documentation of its USB host API; one [review](https://github.com/post-quantum-reserve/core/pull/445#pullrequestreview-6473692047) of #445, before the commit that answers it; and the project's private notes on working rules.

**Not opened or searched for:** Trezor's source code, `.proto` files or `trezorlib`; this repository's `wire.py`, `adapter.py` and `emulator.py`.

**Seen without asking.** The same private note on Trezor support that entry 1 describes, which this session was told not to read, was put into its context automatically. It holds a few protocol facts learned from Trezor's source, and no source text. The session used nothing from it. The device identifiers, the interface and the packet size in `TrezorUsb.kt` come from brief §2, and the messages in `SoftTrezor.kt` from the brief's tables. What entry 1 says about training data applies here too.

A second private note was put into the context the same way at 05:31:51 UTC on 23 December 2026. The last change to this code (`c1a1a7f`) was committed at 05:21:58, before that. After it came this record, one comment in `TrezorScreen.kt` (`5a8182a`) and merges of `main`. The note reports how Trezor emulators behaved with `crates/aegis-trezor`. It holds no source text, but its author had read Trezor's Python client. Nothing in this pull request comes from it. The signed determination below mentions only the first note, because its text was written before the second one arrived. The Trezor facts were taken out of both notes at about 05:35.

**Determination.** This code has its own, [below](#android-trezor-code).

### 3. Signing in the Android app

The same session as entry 2, on 23 December 2026, with the same sources and the same limits. It changes the files of entry 2 and adds `App::trezor_plan` in `crates/aegis-jni/src/app.rs`, its tests and `trezor_payment.json`. The replies in that file come from the software device in `aegis-trezor`'s tests, not from a real Trezor. `crates/aegis-trezor` is unchanged.

For this part the session also read the amended brief (#457, commit 6612b93) and the same reviewer's later reviews of #445 ([1](https://github.com/post-quantum-reserve/core/pull/445#pullrequestreview-6473930017), [2](https://github.com/post-quantum-reserve/core/pull/445#pullrequestreview-6474186235), [3](https://github.com/post-quantum-reserve/core/pull/445#pullrequestreview-6474532811), [4](https://github.com/post-quantum-reserve/core/pull/445#pullrequestreview-6474728804)), and the first [review](https://github.com/post-quantum-reserve/core/pull/492#pullrequestreview-6475404747) of this change, #492, with its tests. That reviewer worked without Trezor's source. From the brief's sections 2, 5, 6 and 9 come the wait for a Trezor that is locked or not yet connected, what the app says when a Trezor does not answer, the PIN prompt, and the advice on an address that takes two pages. The facts came from the brief on `main` and were not sent to the session another way. The two project notes named in entry 2 were the only ones with facts about how Trezors behave that reached the session before 05:35 UTC. The second arrived while the signing code was being written; nothing here comes from either. Later copies of the project's notes on Trezor were loaded too, after such facts had been taken out of them; they hold status and decisions. It also saw the brief's next amendment (#487, f71d8d7), which this change does not use.

### 4. A Failure in answer to Initialize (`crates/aegis-trezor`)

A change to the library after its first version, to follow the brief's amended §§5 and 8, with the tests its §9 asks for.

| | |
| --- | --- |
| Date | 23 December 2026 |
| Starting commit | `f71d8d7` on `main`, brought up to `e4c7704` for the amended brief. The work is the commits of the pull request that adds this entry. |
| Tool and model | Claude Code (Claude Opus 5.6) |
| Session | `session_012Ev8jsjLfvQXPje1Jdsoeb`, a fresh session that wrote neither the brief nor any earlier Trezor code |

**Read:** the brief and its changes since `c6eb767`; this record; `aegis-trezor`, its tests and README; the first 330 lines of `crates/aegis-jni/src/trezor.rs`, to see how the app uses the library; the lines of the [roadmap](../roadmap.md) that name Trezor; `AGENTS.md`, `CONSTITUTION.md`, `LESSONS.md` and one repository skill; the names of the files that #492 changes; and two private project notes, on working rules and on GitHub reviews. After the code was written, also a [review](https://github.com/post-quantum-reserve/core/pull/506#pullrequestreview-6475928044) of this change, and parts of `trezor.rs` as #492 left it.

**Opened by mistake:** the whole of the regtest harness's own [provenance record](../payments/experiments/regtest/PROVENANCE.md), which entry 1 lists as not opened. A search for files named `PROVENANCE.md` printed both, before any code was written. The session printed the part with the numbers once more after the code was written, to check a review finding about this paragraph. The record holds:

- the history of the harness's Trezor code, and descriptions of what `wire.py`, `adapter.py` and `emulator.py` do, with function names and one error text. The history also names the functions of Trezor's Python client that the harness used to call, without their code;
- message numbers: Initialize, Success, Failure, Features, ButtonRequest, ButtonAck, GetPublicKey, PublicKey, GetAddress, Address, SignTx, TxRequest, TxAck, LoadDevice and DebugLinkDecision;
- field numbers for the last ten of these except ButtonAck, for five Features fields (2, 3, 4, 12 and 30) and for the parts of a TxAck;
- Trezor's own names for some messages, script types and one debug button, with their values, and for the definition files they come from;
- how the emulator is started and its ports, how many requests each recording has, and the maintainer's determinations for the harness.

Initialize, Failure and Features are the messages that this change is about. Brief §§5 and 6 give the same numbers for them, and the library already had them. The record holds no Trezor source text, and nothing about a Failure in answer to Initialize or about the backup check. The session used nothing from it.

**Not opened or searched for:** Trezor's source code, `.proto` files, `trezorlib` or Trezor's protocol documentation; this repository's `wire.py`, `adapter.py` and `emulator.py` themselves; `crates/aegis-trezor-emulator`, its pull request #449 and its notes; and the pull request pages, reviews and comments of #449, #457, #487 and #501.

**Seen without asking.** Three private project notes were put into this session's context automatically, before it wrote any code: one on the state of this library, one on the plan for Trezor support and one on the state of the emulator tests. The session had been told not to read the last two. All three hold status, decisions and review verdicts, among them that the emulator tests found one gap, which #487 covers. They hold no source text and no facts about how a Trezor behaves. The session said so before it wrote any code.

**Questions.** The session asked about four cases that the brief left open or answered in two ways: code 19 after another Failure, Failure code 4 in a backup check, a malformed Failure, and a further Features while nothing is asked. It took the answers from the amended brief on `main` (`e4c7704`), not from a message. Two answers differed from the code and changed it: Failure code 4, and a further Features while nothing is asked. For the other two the code came first: the session's first commit (`8f59856`, 07:57 UTC) already ended the session on code 19 after another Failure and dropped a malformed Failure, as its own reading of the brief at `f71d8d7`. The brief has said so only since `e4c7704` (08:19 UTC).

What entry 1 says about training data applies here too.

**Determination.** The signed determination for `crates/aegis-trezor`, [below](#cratesaegis-trezor), covers later changes only if they follow the same process and are recorded here. On 23 December 2026 at 10:51 UTC, @richardmentormatch decided that it covers this change. The question was put on a decision card in the project's chat: "Does your signed clean-room statement for the Trezor library also cover the update in PR 506?" The answer chosen was "Yes, it covers this". The card named the two departures recorded above: the harness record, printed twice by mistake, and the two rules that were in the code before the brief had them. The signed text below is unchanged.

### 5. Two messages in the Android app

The same session as entries 2 and 3, on 23 December 2026, with the same limits. It corrects what the app says when a Trezor never says what it is and when it is busy, in `crates/aegis-jni/src/trezor.rs`, with a test. The thread that wrote entry 4 found both. The words follow brief §5 on `main` at `30a5c7a`. The session also read entry 4 of this record. `crates/aegis-trezor` is unchanged.

### 6. Three small answers to a review (`crates/aegis-trezor`, `crates/aegis-jni/src/trezor.rs`)

A new session on 26 December 2026 (Claude Code, Claude Opus 5.6). It wrote neither the brief nor the earlier Trezor code. It fixed finding F-36 of [#686](https://github.com/continuon-org/core/issues/686), whose text describes the behaviour in words and gives no code:

- a request for a recovery word gets its own message also while nothing is asked of the device (brief §8);
- a TxRequest of type 2 with an index, or of type 3 with an index or a transaction ID, is refused, and a field that the brief does not list is skipped (brief §4);
- a page count of 10 or more is not shown (brief §6 calls it only a hint).

**Read:** `BRIEF.md` on `main`, both crates' own code and tests, `TrezorScreen.kt`, the end of this record (entries 4 and 5 and what follows), and the text of F-36. It did not read the reproducer code under F-36.

**Not opened or searched for:** Trezor's source code, `.proto` files, `trezorlib`, Trezor's protocol documentation, `crates/aegis-trezor-emulator` and its notes, and this repository's `wire.py`, `adapter.py` and `emulator.py`.

**Also read:** three private project notes, on the state of this library, of the Android Trezor code and of the plan for Trezor support. They hold status, decisions and review verdicts, and no source text.

What entry 1 says about training data applies here too.

## Third-party crates considered

| Crate | Licence | Decision |
| --- | --- | --- |
| `trezor-client` 0.1.6 | MIT or Apache-2.0 | Not used. Generated from the LGPL message definitions, and brings its own USB and protobuf stack. |
| `trezor-connect-rs` 10.0.1 | MIT | Not used. Bundles Trezor's message definition files and depends on `bitcoin` (CC0-1.0, not in [deny.toml](../../deny.toml)). |
| `trezor-thp` 0.1.1 | MIT or Apache-2.0 | Candidate for the Safe 7 only. It depends on `trezor-noise-protocol` 0.2.1, whose licence (Unlicense) is not in deny.toml. To be settled before the Safe 7 brief. |

## Maintainer determinations

### `crates/aegis-trezor`

**Signed.** Made by @richardmentormatch on 2026-12-23, by approving this exact text on a decision card in the project's planning thread. Drafted by Claude Code (Claude Opus 5.6). It covers product code only. The harness determination of 16 December 2026 is separate.

> As maintainer, I determine that `crates/aegis-trezor`, as first merged from #409, complies with Constitution §3.1.
>
> 1. **What it uses.** The library speaks Trezor's published device interface: message numbers, field numbers, values and packet format. These are facts needed for the two devices to talk to each other. No Trezor source text is known to have been copied.
> 2. **How it was written.** One session read Trezor's LGPL and GPL files and wrote `BRIEF.md` in its own words. A different session, which did not open those files, wrote the library from that brief.
> 3. **What I accept as disclosed.** Both sessions used the same AI model, and its training data may include public Trezor code. Two private project notes were loaded into the writing session before it wrote any code. They contain some facts learned from Trezor's source and some details of how its firmware works inside, but no source text and no list of message fields.
> 4. **Limits.** Later changes are covered only if they follow the same process and are recorded here. The Safe 7 protocol needs its own brief and statement. If copied copyleft text is found, this determination lapses, and the affected code must be removed or rebuilt.
>
> Signed: @richardmentormatch, 2026-12-23

### Android Trezor code

**Signed.** Made by @richardmentormatch on 2026-12-23, by approving this exact text on a decision card in the project thread that wrote the code. Drafted by Claude Code (Claude Opus 5.6).

> As maintainer, I determine that the Android Trezor code, as first merged from #445, complies with Constitution §3.1. This code is `crates/aegis-jni/src/trezor.rs`, the app's `TrezorUsb.kt`, `TrezorRun.kt` and `TrezorScreen.kt`, and the test files `SoftTrezor.kt`, `TrezorSmoke.kt` and `crates/aegis-jni/tests/trezor.rs`.
>
> 1. **What it uses.** The code finds a Trezor over USB, carries packets for `crates/aegis-trezor`, and shows the session to the owner. The device identifiers and packet size, and the message numbers and fields in the test device, are facts needed for the two devices to talk to each other. No Trezor source text is known to have been copied.
> 2. **How it was written.** The session that wrote it worked from `BRIEF.md`, the library and Android's own documentation. It wrote neither the brief nor the library, and it did not open Trezor's source.
> 3. **What I accept as disclosed.** It used the same AI model as the earlier sessions, and that model's training data may include public Trezor code. A private project note was loaded into the session automatically. It contains some facts learned from Trezor's source, but no source text.
> 4. **Limits.** Later changes, including signing with the Trezor, are covered only if they follow the same process and are recorded in this file. If copied copyleft text is found, this determination lapses, and the affected code must be removed or rebuilt.
>
> Signed: @richardmentormatch, 2026-12-23
