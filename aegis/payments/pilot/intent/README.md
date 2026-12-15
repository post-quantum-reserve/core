# What a payment reader can decide from decoded fields

Draft for [#222](https://github.com/post-quantum-reserve/core/issues/222) and [#219](https://github.com/post-quantum-reserve/core/issues/219). This is a Lean model of part of the [proposed policy](https://github.com/post-quantum-reserve/core/pull/224). It has no signing or device interface.

**The same 51,000 satoshi debit can be right or wrong.** Consider a payment of 50,000 from an input of 200,000 with a second output of 149,000. The fee is 1,000. When the owner independently confirms that the second output belongs to them, the debit is 51,000. At those two caps, both compiled guards return zero. The recipient still matters.

| Public control | First script | Ownership of second output | Fee | Debit | Model verdict |
| --- | --- | --- | --- | --- | --- |
| A | Intended | Established | 1,000 | 51,000 | MATCH |
| D | Different | Established | 1,000 | 51,000 | REJECT |
| C | Intended | Unknown | 1,000 | Unknown | UNKNOWN |
| E | Different | Unknown | 1,000 | Unknown | REJECT and retain ownership gap |

[Cases.lean](Cases.lean) checks the entire report in order A through I, including each separate cap, both caps, missing funding and established absence of change. All cases are public examples. They carry no evidence of comparative performance against Suite.

## What Lean checks

[Intent.lean](Intent.lean) compares a 256-bit network identifier, all 176 bits of the decoded recipient script and a 64-bit satoshi amount. It returns a record of facts and failures before selecting a verdict. Known failures take precedence over gaps.

| Theorem | Guarantee |
| --- | --- |
| match_iff | MATCH exactly when the destinations agree, the independence premise holds, funding and retention are established and some nonnegative fee balances the payment with both inclusive caps satisfied. The report uses subtraction. The specification uses addition. |
| substitution | Replacing the observed script by any script different from the instruction forces REJECT and preserves the entire report except for setting the wrong-script flag. |
| partial_info | With verified funding, valid totals and an unverified second output, fee remains exact, debit stays absent and exceeding the fee cap forces rejection. |
| provenance | When the independence flag is false, MATCH is impossible. |
| intent_required | Hold the proposal fixed and change only the owner's intended script. Any deterministic decision procedure whose observations coincide in those two worlds must disagree with at least one required decision. This is conditional on identical observations. A person with a separate record can distinguish the worlds. |

[Bridge.lean](Bridge.lean) connects the decoded model to [two AArch64 arithmetic images](../guard/README.md). For established funding and an owned second output, **bridge** exhibits a returning trace in each image with one common status word. MATCH is equivalent to zero status together with independent intent and destination equality. **no_change** covers a single output. **separation** proves opposite decisions despite zero status in both images. No machine theorem is claimed for recipient comparison, report construction or the consumer.

## What must already be true

The model assumes a supported and correctly decoded proposal with a designated first output. It takes network evidence, script derivation, authorization of the outpoint, the change policy, time window and current revision as prior checks. The funding amount and ownership classification are inputs. An unverified output has a visible amount but unknown ownership. A disowned output is a known violation. An absent second output is established structurally.

The independence bit is a premise supplied by a trusted context. A wallet cannot establish it by asserting it. An inconsistency against an untrusted record is only an inconsistency. Even a model MATCH covers only this subset of the policy. It cannot authorize a payment. No theorem yet connects an address, original transaction bytes, device request, signed result or displayed receipt to these inputs.

## Replay and review

Run [the isolated replay](../README.md#rebuild-in-isolation) from the repository root. The script compiles each module, checks its declared axiom dependencies, exports the named results and rechecks the exports with leanchecker and con-ron. The two guard images retain their original calling assumptions. No new toolchain is required.

A separate reviewer should derive the intended truth conditions from #222 and #218 before inspecting these definitions. Check especially the meanings of absent, unverified and disowned change, the source of independent intent, and whether the proposed first-output restriction is workable. The same author wrote this model and its examples. No independent specification freeze or sealed evaluation has occurred.

Next prove that decoding an accepted proposal consumes all bytes and yields exactly the first output's script and amount, preserving order and rejecting ambiguous profiles. An independent source for the intended destination remains necessary.
