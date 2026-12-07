# SP2-44 — guardian and relay equivalence

Test-only native equivalence continuation (T24, Q14, Q50.2; F3 gate 14).
Three native relay versions, with unguarded/guarded sender, native guardian
co-signing status and v3 payer restrictions, now have a differential against
the same prepared native processor without inert DRWA sentinels. Unmarked,
initial marker and retained nonzero marker fixtures with expired/restricted
sentinels preserve every protected sentinel and match native code, errors,
gas/fees, logs, intermediate outputs, accounts, guardians and ordinary ESDT
balance outcomes. Native prepared processors start after interceptor
authentication. This is not a regulated transfer or a signature admission
test; no new guardian hook, fee, policy, epoch, or role is implemented.

| ID | Needed input | Consequence |
|---|---|---|
| SP2-44-Q1 (Q14, Q50.2; SP2-42) | Actual admitted holder profile/decision inputs and exact authenticated direct/relay native producer matrix, with actual selected activation flags and fees. | No product regulated relay/guardian claim from inert sentinels alone. |
| SP2-44-Q2 (T24, SP2-42/43) | Real regulated local and delayed delivery/refusal matrix, source/destination accounting and independent native signature, custody and expiry evidence. | Qualification remains conditional; guardians do not become compliance authorities or DRWA eligibility invalidators. |

No production function changed; changed-function statement coverage is not
applicable to this test-only continuation.

Round-21 independent qualification adds real ephemeral sender, guardian and
relay-v3 signatures and native interception before the original shard owner.
The repository's loaded activation flags (all four relay flags, guardian and
processor selection) are exercised in an ordinary FT control for guarded and
unguarded accounts, each directly and through a funded independent payer.
Included insufficient-balance refusal, native fee ownership, unused-gas
refund, nonce, same-shard outputs and commit/recreate assertions are independent
of regulated admission. Guardian provider unavailability is checked at the
read-only DRWA direct FT prelude: error, no fee/nonce or account journal change.
This is a consumer-boundary error control; no upstream storage fault or
guardian lifecycle failure is reproduced. The pending-guardian lifecycle
bypass is not callable from the direct FT prelude; no new hook is installed.

The actual committed holder profile/decision writer, current CEB-bound reader
and native regulated value-route caller remain prerequisites of Q1/Q2. The
ordinary controls and public-boundary refusal are not a regulated compliance
or positive-route result.

The ordinary cross-shard continuation uses the original signed transaction
and two native owning shard processors, with guarded sender and recipient.
Both direct and native v3 payment paths assert source debit/refusal, exact
failed-original output, no destination handling of a refused source, no
duplicate fee, and preserved guardian state and positions after trie
recreation. The two-processor test is not consensus or a regulated delivery.
