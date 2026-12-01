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
