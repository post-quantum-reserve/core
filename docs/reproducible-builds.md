# Reproducible builds

Two people who build the same commit should get the same binary, so a release can be checked without trusting whoever built it. The red-team window needs a reproducible node release before it opens ([`docs/roadmap.md`](./roadmap.md) §3, #71, #99).

## What exists

- **The Aegis APK** is already reproducible (#217). `aegis/android/build.sh release` builds it with the compilers pinned in `aegis/android/release-toolchain.env`, and [`aegis-android-release.yml`](../.github/workflows/aegis-android-release.yml) builds it on two different runner images and compares every byte.
- **Node and wallet binaries:** [`scripts/repro_build.sh`](../scripts/repro_build.sh) follows the same method. It clears caller settings that change the output, maps the three machine-dependent source paths (checkout, Cargo home, Rust source) to fixed names, copies HEAD's tracked files to two different paths, builds each, and compares the bytes.
- **CI for the wallet:** [`wallet-release-repro.yml`](../.github/workflows/wallet-release-repro.yml) runs the script on two runner images, the second with a different checkout path, home directory, Cargo home, time zone, locale and umask, and fails unless the binaries match. It has not run on GitHub yet.

## What it has shown

All runs below used Rust 1.97.0 on one Linux x86-64 machine, on 2026-12-25, for `pqr-wallet` at commit `572e1621bc045ced82d7387b15e94ac7a0699c08`.

| Run | SHA-256 |
| --- | --- |
| `repro_build.sh`, two copies at different paths | `da54ff54203143862f50ac9ebc6c8b392b19f155d348774af8a7610c1b37a86c` (both) |
| `repro_build.sh` with a separate, freshly filled Cargo home | `da54ff54203143862f50ac9ebc6c8b392b19f155d348774af8a7610c1b37a86c` (both) |
| `repro_build.sh` as the CI second job runs it: other checkout path, home, Cargo home, `TZ=Pacific/Kiritimati`, `LC_ALL=C`, `umask 077` | `da54ff54203143862f50ac9ebc6c8b392b19f155d348774af8a7610c1b37a86c` (both) |
| Plain `cargo build --release`, default Cargo home | starts `1676a562c02b3188` |
| Plain `cargo build --release`, the separate Cargo home | starts `09c01a1e2db63770` |

Without the path remapping, the Cargo home changes the binary; with it, the binary does not depend on the checkout path or the Cargo home. These runs do not show that another machine or Linux distribution gives the same bytes.

The hash holds only for the script's settings and Rust version. `RUST_VERSION` overrides the default of 1.97.0, the version CI's `G3e` job pins.

## What is left

1. **One release compiler.** The Aegis release pins Rust 1.100.1 and `G3e` pins 1.97.0. A node release should name one version in a file of its own, as `release-toolchain.env` does for Aegis, rather than in a repository-wide `rust-toolchain.toml`, which would also move the Android jobs.
2. **A first green run** of the wallet CI job on GitHub, which tests a second OS image.
3. **The node binary.** `crates/node` has no binary yet; once it has one, it gets the same CI job.
4. **A second operator** who runs the script on their own machine and publishes the hash for the same commit.
5. **A published attestation format**: commit, toolchain, target, binary hash and operator, signed with the operator's key.

*Assisted-by: Claude app (Claude Opus 5.5)*
