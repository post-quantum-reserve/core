# Reproducible builds

Two people who build the same commit should get the same binary, so a release can be checked without trusting whoever built it. The red-team window needs a reproducible node release before it opens ([`docs/roadmap.md`](./roadmap.md) §3, #71, #99).

## What exists

- **The Aegis APK** is reproducible (#217, #439). `aegis/android/build.sh release` builds it with the compilers pinned in `aegis/android/release-toolchain.env`, and [`aegis-android-release.yml`](../.github/workflows/aegis-android-release.yml) builds it on two different runner images and compares every byte.
- **The wallet binary `pqr-wallet`:** [`scripts/repro_build.sh`](../scripts/repro_build.sh) copies HEAD's tracked files to two different paths, builds each and compares the bytes. It uses a new Cargo home, so every crate is downloaded and checked against `Cargo.lock`. It drops the caller's environment except what it needs to find programs and reach the network, stops if git changed any file while copying the source, stops if cargo would read a settings file from a folder above the build, and maps the three machine-dependent source paths (checkout, Cargo home, Rust source) to fixed names.
- **CI for the wallet:** [`wallet-release-repro.yml`](../.github/workflows/wallet-release-repro.yml) runs the script on two runner images and fails unless the binaries match.

To check a commit yourself, on x86_64 Linux with glibc (not Alpine), rustup, git, a C compiler and internet access:

```bash
scripts/repro_build.sh
```

On a computer that other people also use, set `TMPDIR` to a folder that they cannot write to, and whose parent folders they cannot write to either. Otherwise they can add cargo settings above the build while it runs.

## The release compiler

[`scripts/release-toolchain.env`](../scripts/release-toolchain.env) names one compiler, one compiler host and one target for every released command-line program: Rust 1.100.1, chosen on 2026-12-25 to match the Aegis release, running on `x86_64-unknown-linux-gnu` and building for `x86_64-unknown-linux-musl`. The host matters too: the same Rust version built for Alpine gives other bytes. The script reads this file as text and never runs it as shell code, so it stops at anything but comments and those three plain values. It is a file of its own because a repository-wide `rust-toolchain.toml` would also move the Android and test jobs. CI's `G3e` lint job stays on its own version, 1.97.0, which has no effect on released bytes.

The musl target matters. With the usual `x86_64-unknown-linux-gnu` target, the program contains start-up code and version text from the building machine's own C compiler and C library, so two Linux versions give different bytes. The script instead links a static program with only the linker, C library and start-up files that come with the pinned Rust toolchain. The result also runs on any x86_64 Linux.

## What it has shown

All runs below built `pqr-wallet` with Rust 1.100.1 on 2026-12-25, from the source at main's `61db317`, on one physical machine. The Ubuntu rows ran in containers with that release's own C compiler.

| Settings | Built on | SHA-256 starts |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` (first draft of the script) | Ubuntu 24.04, GCC 13.3 | `9abcdacb143b6c59` |
| `x86_64-unknown-linux-gnu` (first draft of the script) | Ubuntu 26.04, GCC 15.2 | `7f471f4b830038f6` |
| `scripts/repro_build.sh` | Ubuntu 24.04, GCC 13.3 | `7af27192933a7613` |
| `scripts/repro_build.sh` | Ubuntu 26.04, GCC 15.2 | `7af27192933a7613` |
| `scripts/repro_build.sh`, other build folder with a space, umask 077, caller's `RUSTFLAGS` set | the host | `7af27192933a7613` |

In every row the script's own two builds matched, so two builds on one machine cannot show the problem of the first two rows. The full digest is `7af27192933a761393868c2d4e24c8d8d37811e194bf5db82a0999baf22e7321`. It changes when the compiled code of the wallet, its dependencies or the pins change.

These runs shared one copy of the Rust toolchain. They do not show that the toolchain itself is honest, and they are not a check by an independent operator. rustup does not check an installed toolchain again, so build a release with a freshly installed one.

## What is left

1. **The other programs.** `pqr-wallet-online` builds reproducibly on one machine with the same script (`scripts/repro_build.sh wallet-online pqr-wallet-online`) but has no CI job. `pqr-node` (`crates/node-cli`) has no CI job either.
2. **A second operator** who runs the script on their own machine and publishes the hash for the same commit.
3. **A published attestation format**: commit, toolchain, target, binary hash and operator, signed with the operator's key.

*Assisted-by: Claude app (Claude Opus 5.5)*
*Assisted-by: Claude Code (Claude Opus 5.6)*
