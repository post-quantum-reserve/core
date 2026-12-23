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

**Read:** the brief and this record; `one.json`, `fixture.json` and `three.json`, decoded with a throwaway script written from the brief; the [regtest harness README](../payments/experiments/regtest/README.md); parts of the [phone-verifier specification](../phone-verifier.md) and the [roadmap](../roadmap.md); `AGENTS.md`, `CONSTITUTION.md`, parts of `LESSONS.md` and its entries, and one repository skill; source and tests of `aegis-check`; the README of `aegis-qr`; and the project's private notes on working rules.

**Not opened or searched for:** Trezor's source code, `.proto` files, `trezorlib`, or any library or article that reproduces them; this repository's `wire.py`, `adapter.py` and `emulator.py`; and the harness's own provenance record.

**Seen without asking.** Two private project notes that this session was told not to read were put into its context automatically, after it had read the brief and before it wrote any code. One is the plan for Trezor support in version 1: product decisions, which models use which protocol, firmware minimums, licence findings and the state of this work. The other describes an experiment with Aegis code inside Trezor's firmware: results, memory sizes, and the numbers and names of three messages that experiment added itself. Neither quotes Trezor source or lists Trezor's message fields. Nothing in the crate comes from them.

**What this cannot show.** The model's training data may include public Trezor code, and a session cannot inspect or rule that out. What can be checked is that each interface fact in the crate has a source in the brief. One was missing at first, the byte order of the master fingerprint. The session asked for it, wrote a guess marked as an assumption, and settled it from the amended brief (`36f4056`), not from a message.

## Third-party crates considered

| Crate | Licence | Decision |
| --- | --- | --- |
| `trezor-client` 0.1.6 | MIT or Apache-2.0 | Not used. Generated from the LGPL message definitions, and brings its own USB and protobuf stack. |
| `trezor-connect-rs` 10.0.1 | MIT | Not used. Bundles Trezor's message definition files and depends on `bitcoin` (CC0-1.0, not in [deny.toml](../../deny.toml)). |
| `trezor-thp` 0.1.1 | MIT or Apache-2.0 | Candidate for the Safe 7 only. It depends on `trezor-noise-protocol` 0.2.1, whose licence (Unlicense) is not in deny.toml. To be settled before the Safe 7 brief. |

## Maintainer determination

**Pending.** A maintainer must state here, before codec code is merged, whether restating these interface facts and implementing from this brief complies with Constitution §3.1. The harness determination of 16 December 2026 does not extend to product code.
