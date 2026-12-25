# Constitution §3.1 determination

Drafted by Claude Code (Claude Opus 5.6), 23 December 2026. It is kept here and not in `aegis/trezor/PROVENANCE.md`, because clean-room sessions read that file.

> As maintainer, I determine that the test program `crates/aegis-trezor-emulator`, as first merged from #449, complies with Constitution §3.1.
>
> 1. **What it is.** A test program that is never shipped or published. It starts Trezor's own emulators as separate programs and talks to them over a local connection. No GPL or LGPL code is committed, linked or passed on.
> 2. **What I accept as disclosed.** This is not clean-room work. Its author read parts of Trezor's LGPL Python client. Everything known to come from there is listed in the crate's README, including two small behaviours that follow that client. A comparison with `trezorlib` 0.20.2 found no copied passage.
> 3. **Why it complies.** What was taken are facts about how to operate an external program through its own test interface. The code that uses them is ours.
> 4. **Limits.** Product code must not copy from this program. Sessions that write `crates/aegis-trezor` or the Android Trezor code must not open it. If copied copyleft text is found, this determination lapses, and the affected code must be removed or rewritten.

**Signed:** Richard (@richardmentormatch), maintainer, 23 December 2026. Richard approved this exact text on a decision card in the project thread of #449; Claude Code recorded it here.
