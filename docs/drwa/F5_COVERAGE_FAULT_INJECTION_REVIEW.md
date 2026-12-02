# F5 round-18 defensive-return fault-injection review (entry 153)

Base: `5e2587d6ccb43f2fd7651b9f5901c07259caf4aa`. Scope: the seven
remaining whole-function targets from F5's coverage-eight review. Test-only
work: no production seam, control, guard or coverage-policy edit.

## Reached, safe refusal

`process/drwa/nativeClassification.go:775`: the current candidate writer
is an actual collaborator. Inject a premature accumulator through its
existing `RegistryRegistration.SetOpenEffects` setter, before the outer
classification owner has one, and request a different same-store
accumulator. New test
`TestQualF5RegistrationOpenEffectsRefusesPrematureWriterInstallation`
observes `ErrInvalidRegistryRegistration`, the outer accumulator stays nil,
the candidate and its original writer accumulator stay identical, and the
native root/journal are unchanged. The previously uncovered return was hit
in the targeted normal profile. The injection is a concrete setter call,
not direct field corruption.

## Reached, no-partial-installation property FAILED

Three isolated diagnostic tests at the coverage-eight base exercise the
actual fault seam and assert the requested no-installation property. They
all reach their target return, get the correct error and preserve the
ledger root/journal, but **fail** the in-memory installation assertions:

| Source | Injected collaborator fault | Observed failure |
|---|---|---|
| `factory/processing/drwaAdminEffects.go:74` | Existing CoreComponentsHolder's second InternalMarshalizer lookup reports nil, after the first real constructor/real container Add succeeded. | Joined registration-binding constructor error and nil returned destination, but the native container still resolves AdminEffectFunctionName. |
| `factory/processing/drwaAdminEffects.go:78` | Existing BuiltInFunctionContainer Add test double prematurely calls the destination's real genesis-binding setter, then delegates to the actual native Add. | ErrInvalidAdminEffect and nil returned destination, but the native container still resolves the installed function. |
| `factory/processing/drwaPhaseDrivers.go:103` | Existing HeaderTimeSource nil-report seam withdraws availability between the first predicate and the real setter. | ErrPhaseDriver and no phase presenter, but bootstrapState and activationState remain installed in the owner. |

The first two have installed the function before their failure
(drwaAdminEffects.go:62); the last has assigned both owner fields before its
failure (drwaPhaseDrivers.go:89). These are failures of the requested
no-partial-installation contract, not assertions of external exploitability,
ledger-state corruption or published-node behaviour. The isolated diagnostics,
source and failing normal profile are retained under
`evidence/f_lanes/f5_coverage_fault_injection/diagnostic/`; the failing tests
are **not** in the passing branch and receive no coverage credit on it.
Production correction requires separate authority. Do not change the
assertions to accept partial installation or substitute a fake container
that reports Add success without performing Add.

## Dead-code-for-review: no existing injectable seam

Here “no seam” denotes a concrete, nonreplaceable constructor/setter or
result, not a claim to remove defence-in-depth guards. The former
lawful-input review gives the detailed invariant proofs. No monkeypatch,
unsafe code rewrite, private pointer mutation via unrelated callbacks,
or artificial concurrency/data race is used to change those invariants.

| Uncovered return | Why an existing collaborator cannot inject that precise failure |
|---|---|
| `factory/processing/drwaPhaseDrivers.go:65` | NewPhaseAcknowledgements returns its fresh concrete presenter with a private empty map; the fixed and defined family/phase and already-created phase source go directly to the concrete SetPhase (phaseAcknowledgements.go:74–111). No injectable setter, map or source return at this boundary. |
| same file `:69` | The concrete NewActivationStateOrigin receives the exact phase and funding pointers already accepted by NewBootstrapStateOrigin (bootstrapStateOrigin.go:82–89; activationStateOrigin.go:53–58). No injected constructor, substitute result or funding-pointer setter between them. |
| same file `:87` | Both concrete setters use the same codec, funding block and retained limits on fresh retention records (dependencyRetention.go:22–28; bootstrapStateOrigin.go:73–79; activationStateOrigin.go:44–49). No collaborator is invoked by the second setter that could produce its own failure. |
| same file `:92` | Concrete NewPhaseDrivers only rejects nil bootstrap/presenter (phaseDrivers.go:100–105), each an already-successful concrete constructor result; no constructor callback. |
| same file `:95` | Concrete SetActivation rejects a nil operand or an already-set field (phaseDrivers.go:90–96), impossible on the fresh driver and concrete successfully constructed activation; no setter seam. |
| same file `:110` | Concrete SetAcknowledgePrice rejects zero or pre-existing value (phaseDrivers.go:77–83); guard already selected a nonzero argument and the driver is fresh. No callback or replaceable setter. |
| `factory/processing/drwaRegistrationIngress.go:122,132,145,157` | Each constructor is a concrete method on the already-created ingress, validates only receiver and nonzero primitive arguments (registrationWithdrawalIngress.go:119–123/220–224, registrationEnrolmentIngress.go:50–54, registrationAdmissionDecisionIngress.go:58–62), then returns a closure. Validity was checked by NewRegistrationIngress (registrationIngress.go:111–120) and price by the immediate branch. Interfaces inside the returned closure are invoked later, not while constructing it; no constructor seam. |
| `process/drwa/registrationIngress.go:205` | RegistrationCallOwner.admission is concrete *RegistrationAdmission; registerTokenForCreation accepts only concrete registration/candidate owners in its owned path (registrationIntentOwner.go:230–243). Native creator callbacks with nil output are already refused before writes (registryRegistration.go:221–227); on success the concrete writer returns the same nonnil output (L312), propagated by the concrete owned writer/guard. The existing WithHeaderTime seam returns the executed output or an error, never substitutes a nil success (headertime/evaluatedHeaderTime.go:210–235). No injectable nil-success return after the writer. |
| `process/drwa/setupAdminState.go:123` | The concrete newRegistrationRecords returns nonnil codec on success; newCEBDecoder checks only nil (registrationRecords.go:66–77; cebDecoder.go:14–19). The decoder is not an interface-injected constructor and has no failing collaborator after accepting a nonnil codec. |
| `process/drwa/supplyNativeOperation.go:61,84` | The private freshly constructed guard only observes account operations; failing or changing nil-report account collaborators can make normal constructor guards refuse but never set guard.first during this construction. Existing counting/failing-store tests cover all five names. The pinned Common constructor (go.mod:203, f15e7a9fce70, builtInFunctions/creator.go:50–89/133 onward) builds a new native container and performs no account read or write in construction. No injected guarded adapter/creator callback has access to that private guard. |
| same file `:77,81` | The concrete native creator owns a fresh private container and registers all five accepted names (pinned Common builtInFunctions/creator.go:257,266,287,296,305); successful construction gives their concrete supply-gated types. Get/type-assertion failure cannot be substituted via its constructor args; the actual returned container is not caller-injected. |

No safety assertion was weakened. Only the safe writer fault is added to the
candidate tests. Three reachable but unsafe fault returns and the no-seam returns
remain review items and below the unchanged hybrid threshold where applicable.
