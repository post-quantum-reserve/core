#!/usr/bin/env python3
"""Deterministically trim the NIST ACVP SLH-DSA (FIPS 205) demo vector sets
to the compact offline subset committed in tests/fixtures/.

Usage:
    python3 extract_acvp_slh_dsa.py <dir-with-upstream-json>

The input directory must contain the six files
    SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/{prompt,expectedResults}.json
flattened as {keyGen,sigGen,sigVer}-{prompt,expectedResults}.json, taken
from usnistgov/ACVP-Server at the pinned commit below. Their SHA-256
hashes are verified against the manifest constants before extraction;
any mismatch aborts. Selection rules (first match wins, in tcId order):

  keyGen  tgId 1 (SHA2-128s) and 2 (SHAKE-128s): first 2 cases each.
  sigGen  pure    tgId 19/25: first empty-context case + first 255-byte
                  context case.
          preHash tgId 20/26: first SHA2-* case + first SHA3-*/SHAKE-*
                  case.
  sigVer  pure tgId 19/25 and preHash tgId 20/26: first valid case +
          first 2 invalid cases each.

Outputs (next to this script's crate):
  tests/fixtures/slh_dsa_acvp.rs      generated Rust fixture table
  tests/fixtures/slh_dsa_acvp.manifest.json
      upstream commit, upstream file hashes, selection, fixture hash.
Re-running on the same upstream files is byte-identical.
"""
import hashlib
import json
import pathlib
import sys

UPSTREAM_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
UPSTREAM_SHA256 = {
    "keyGen-prompt.json": "20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6",
    "keyGen-expectedResults.json": "d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092",
    "sigGen-prompt.json": "b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a",
    "sigGen-expectedResults.json": "4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf",
    "sigVer-prompt.json": "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad",
    "sigVer-expectedResults.json": "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe",
}
SCHEME_ID = {"SLH-DSA-SHA2-128s": 0x01, "SLH-DSA-SHAKE-128s": 0x02}


def load(src, mode):
    prompt = json.loads((src / f"{mode}-prompt.json").read_text())
    expected = json.loads((src / f"{mode}-expectedResults.json").read_text())
    assert prompt["isSample"] in (True, "True"), "expected the ACVP demo (sample) set"
    exp = {g["tgId"]: {t["tcId"]: t for t in g["tests"]} for g in expected["testGroups"]}
    groups = {}
    for g in prompt["testGroups"]:
        if g["parameterSet"] in SCHEME_ID:
            groups[g["tgId"]] = (g, exp[g["tgId"]])
    return groups


def first(tests, pred, n=1):
    out = [t for t in tests if pred(t)][:n]
    assert len(out) == n, "selection rule matched too few cases"
    return out


def main():
    src = pathlib.Path(sys.argv[1])
    for name, want in UPSTREAM_SHA256.items():
        got = hashlib.sha256((src / name).read_bytes()).hexdigest()
        assert got == want, f"{name}: sha256 {got} != pinned {want}"

    rows = {"keygen": [], "siggen": [], "sigver": []}
    kg = load(src, "keyGen")
    for tg in (1, 2):
        g, exp = kg[tg]
        for t in g["tests"][:2]:
            e = exp[t["tcId"]]
            rows["keygen"].append((SCHEME_ID[g["parameterSet"]], tg, t["tcId"],
                                   t["skSeed"], t["skPrf"], t["pkSeed"], e["sk"], e["pk"]))
    sg = load(src, "sigGen")
    for tg in (19, 25):
        g, exp = sg[tg]
        picked = first(g["tests"], lambda t: t["context"] == "") + \
            first(g["tests"], lambda t: len(t["context"]) == 510)
        for t in picked:
            rows["siggen"].append((SCHEME_ID[g["parameterSet"]], tg, t["tcId"], "",
                                    t["sk"], t["message"], t["context"],
                                    exp[t["tcId"]]["signature"]))
    for tg in (20, 26):
        g, exp = sg[tg]
        picked = first(g["tests"], lambda t: t["hashAlg"].startswith("SHA2-")) + \
            first(g["tests"], lambda t: not t["hashAlg"].startswith("SHA2-"))
        for t in picked:
            rows["siggen"].append((SCHEME_ID[g["parameterSet"]], tg, t["tcId"],
                                    t["hashAlg"], t["sk"], t["message"], t["context"],
                                    exp[t["tcId"]]["signature"]))
    sv = load(src, "sigVer")
    for tg in (19, 20, 25, 26):
        g, exp = sv[tg]
        picked = first(g["tests"], lambda t: exp[t["tcId"]]["testPassed"]) + \
            first(g["tests"], lambda t: not exp[t["tcId"]]["testPassed"], 2)
        for t in picked:
            rows["sigver"].append((SCHEME_ID[g["parameterSet"]], tg, t["tcId"],
                                    t.get("hashAlg", ""), t["pk"], t["message"],
                                    t["context"], t["signature"],
                                    str(exp[t["tcId"]]["testPassed"]).lower()))

    def table(name, fields, data):
        lines = [f"pub const {name}: &[({fields})] = &["]
        for r in data:
            cells = ", ".join(str(c) if isinstance(c, int) or c in ("true", "false")
                              else f'"{c}"' for c in r)
            lines.append(f"    ({cells}),")
        lines.append("];")
        return "\n".join(lines)

    fixture = "\n".join([
        "// @generated by scripts/extract_acvp_slh_dsa.py - do not edit by hand.",
        "// Trimmed NIST ACVP SLH-DSA (FIPS 205) demo vector subset; see",
        "// slh_dsa_acvp.manifest.json next to this file for the pinned upstream",
        "// commit, upstream SHA-256 hashes and the selection rules.",
        "// Tuple fields are documented at each table.",
        "#![allow(clippy::type_complexity)]",
        "",
        "// (scheme_id, tgId, tcId, skSeed, skPrf, pkSeed, sk, pk) - hex",
        table("ACVP_KEYGEN", "u8, u32, u32, &str, &str, &str, &str, &str", rows["keygen"]),
        "",
        "// (scheme_id, tgId, tcId, hashAlg or \"\" for pure, sk, message, context, signature) - hex",
        table("ACVP_SIGGEN", "u8, u32, u32, &str, &str, &str, &str, &str", rows["siggen"]),
        "",
        "// (scheme_id, tgId, tcId, hashAlg or \"\" for pure, pk, message, context, signature, testPassed) - hex",
        table("ACVP_SIGVER", "u8, u32, u32, &str, &str, &str, &str, &str, bool", rows["sigver"]),
        "",
    ])
    crate = pathlib.Path(__file__).resolve().parent.parent
    out_rs = crate / "tests/fixtures/slh_dsa_acvp.rs"
    out_rs.write_text(fixture)
    manifest = {
        "upstream": "usnistgov/ACVP-Server gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205",
        "upstream_commit": UPSTREAM_COMMIT,
        "is_sample": True,
        "upstream_sha256": UPSTREAM_SHA256,
        "selection": "see scripts/extract_acvp_slh_dsa.py docstring",
        "counts": {k: len(v) for k, v in rows.items()},
        "fixture_file": "slh_dsa_acvp.rs",
        "fixture_sha256": hashlib.sha256(fixture.encode()).hexdigest(),
    }
    (crate / "tests/fixtures/slh_dsa_acvp.manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n")
    print(manifest["counts"], "fixture bytes", len(fixture))


if __name__ == "__main__":
    main()
