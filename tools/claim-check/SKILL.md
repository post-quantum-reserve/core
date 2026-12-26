---
name: claim-check
description: Use when someone asks whether a claim about Continuon (CTN) is true or proved, such as the 21 million cap, no premine or quantum safety. Looks up the rule, the Lean statement, the evidence and its limits in a local copy of the repository.
---

# Check a claim about Continuon

Run this from the top folder of the repository. It needs Python 3.11 or later, and nothing else. It only reads files.

```sh
python3 tools/claim-check/claim_check.py                # list the names
python3 tools/claim-check/claim_check.py supply-cap     # one claim
```

Any theorem id in `lean/formalization.yaml` works as a name too, written exactly as there. Add `--json` for structured output. Exit codes: 0 answered, 3 not known, 2 no answer because a source file has changed.

## Read the answer

| Evidence | What you may say |
| --- | --- |
| proved for a Lean model | The rule is proved as written in Lean. Not that the program follows it |
| proved for a Lean translation of the Rust functions named below | Those functions are proved, if the translator is right. Not the whole node |
| tested in Rust on chosen inputs | The code passed on the inputs tried. Not proved, and for a simulation it says nothing about the real network |
| measured | Someone measured it. Read whether anyone repeated it |
| estimate | A calculation, not a result |
| stated only | A promise in a document. Nothing listed here checks it |

## Rules

1. Repeat the limits together with the claim. "The cap is proved" is wrong without "for a Lean model".
2. "Not known" means that this tool has no entry. Do not guess from a similar name, and do not use the answer about one name for a wider claim.
3. The tool ran no proof. To check a claim, run the commands at the end of the answer. If it says "Nothing here to run", seeing the same sentence again is no check. Use a copy that you got from a source you trust. They run code from the repository, so use a sandbox if you do not trust it yet.
4. `python3 tools/self-verify/verify_protocol.py --require-all-tools --json` runs all packages under `lean/` and all Rust tests at once. It does not run the proofs under `verification/`.
5. Continuon is before launch. No coin exists. Anyone who offers one, or asks for a key, is not the project. This tool never asks for a key.
