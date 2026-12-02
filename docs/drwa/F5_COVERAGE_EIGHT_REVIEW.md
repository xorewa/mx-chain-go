# F5 round-18 coverage-eight review

Measured on local composed base `4b6c4d8b4e74db0d509367f27a4f6b114cc8fc83`
with the unchanged CI hybrid gate, on a normal run of the three affected
packages. Source locators below refer to that production source; the F5
change adds tests and this review only. These are **not** gate exclusions or
a request to remove a guard. The seven source-invariant ceiling cases must
remain under 90% until reviewed; they are not credited as covered.

| Whole function | Baseline statements | Uncovered return(s) and review reason |
|---|---:|---|
| `factory/processing/drwaAdminEffects.go`: installDRWAAdminEffects | 14/16 | L74: the immediately earlier NewAdminEffectFunction (L48–60) already validated the same accounts, marshalizer, hasher, and byte bound through newRegistrationRecords (adminEffectDestination.go L166–176, registrationRecords.go L66–77); NewRegistrationBindingSource (registrationBindingSource.go L54–61) repeats that constructor. A successful native container Add does not replace those immutable construction inputs. L78: a newly constructed function has no genesis binding, the just-successful source is non-nil, and SetGenesisBindingSource (adminEffectDestination.go L198–209) only refuses nil/already-set. |
| `factory/processing/drwaPhaseDrivers.go`: installDRWAPhaseDrivers | 47/54 | L65: NewPhaseAcknowledgements creates an empty phase map (phaseAcknowledgements.go L74–90); SetPhase (L98–111) rejects only unknown family/phase, nil source or already-set entry; the bootstrap family and TYPE_PROFILE_READINESS are defined (convergenceFamilies.go L14/L39), source freshly constructed. L69: NewBootstrapStateOrigin (bootstrapStateOrigin.go L82–89) already proves non-nil phase/funding and equal stores, precisely the subsequent NewActivationStateOrigin conditions (activationStateOrigin.go L53–58). L87: both fresh retention values call dependencyRetention.setLimits with the same phase codec, funding block and retained limits (bootstrapStateOrigin.go L73–79, activationStateOrigin.go L44–49, dependencyRetention.go L22–28); successful first setter implies second. L92: NewPhaseDrivers (phaseDrivers.go L100–105) refuses only nil bootstrap or presenter, both already constructed. L95: SetActivation (phaseDrivers.go L90–96) refuses nil driver/activation or existing activation, all excluded by these fresh constructors. L103: non-nil time source already checked at L101 and fresh drivers have no time source (phaseDrivers.go L67–73). L110: a positive price was checked at L108; fresh drivers have no price (phaseDrivers.go L77–83). |
| `factory/processing/drwaRegistrationIngress.go`: installDRWARegistrationIngress | 26/30 | L122, L132, L145, L157: WithdrawalOperation and IntentCancellationOperation (registrationWithdrawalIngress.go L119–123/L220–224), EnrolmentOperation (registrationEnrolmentIngress.go L50–54), AdmissionOperation (registrationAdmissionDecisionIngress.go L58–62) reject nil receiver/zero price, and for all except enrolment zero validity. The installer has a non-nil ingress (L111), enters the individual paths only for nonzero price (L118/L128/L138/L151), and NewRegistrationIngress requires the same nonzero validity (factory/processing/drwaRegistrationIngress.go L99 and process/drwa/registrationIngress.go L111–120). |
| `node/drwaOriginalStartup_linux.go`: statOriginalMount | 11/13 | L62 and L67 are reachable kernel refusals; new real syscall-fault tests exercise both, with no production hook or alternate implementation. The success/invalid descriptor/type tests assert exact mount metadata, error/zero result, and unchanged file contents. |
| `process/drwa/nativeClassification.go`: SetRegistrationOpenEffects | 8/9 | L775: RegistryRegistration.SetOpenEffects (registryRegistration.go L342–347) rejects nil, already-installed or foreign store. The outer setter checks nil/already-installed/foreign store under its lock; installNext (nativeClassification.go L335–346) creates the writer over m.stores[0] and copies m.open. Therefore a candidate writer cannot have a different store or a non-nil independent accumulator during lawful installation. The retained TestQualCICovEveryCandidateWriterIsOverTheOwnersStoreWithoutAnAccumulator verifies this across first/later candidates and the successful propagation. |
| `process/drwa/registrationIngress.go`: registrationCallOwner.RegisterTokenForAuthenticatedCreation | 8/9 | L205: no success with nil output is possible: registryRegistration.go L221–227 refuses a nil creator output before retention and L312 returns the same non-nil output; registrationAdmission.go L238–253, creationBinding.go L33–64 and registrationIntentOwner.go L181–243 forward output/error through the original operation and guard. New TestQualF5RegistrationCallOwnerRetainsOnlyCompleteNativeResult confirms the owning refusal, no retained state/output, later success and no duplicate. |
| `process/drwa/setupAdminState.go`: NewSetupAdminState | 8/9 | L123: newCEBDecoder (cebDecoder.go L14–19) refuses only a nil codec; newRegistrationRecords (registrationRecords.go L66–77) returns a non-nil constructed codec on success. New TestQualF5SetupAdminStateConstructorIsReadOnlyAndBindsDecoder confirms the exact joined invalid-codec error, shared codec identity and unchanged ledger. |
| `process/drwa/supplyNativeOperation.go`: newSupplyNativeOperation | 23/27 | L61/L84: construction of the pinned actual native container does not access the account store, so the fresh routeNativeGuard cannot record an account error. L77/L81: the switch admits only the five native supply names; all are present and implement the supply-gated interface in the actual pinned Common replacement (go.mod L203, f15e7a9fce70). Retained TestQualCICovSupplyNativeOperationConstructionTouchesNoStore and TestQualLanetCovSupplyOperationConstructionReadsNoAccount exercise all five against a counting/error-refusing store; successful construction proves the interface and no store access. |

The factory installers still have reachable late registration failures
that **do not atomically unwind their unpublished in-memory construction**:
installDRWARegistrationIngress assigns the ingress at L117 and registers
earlier lease operations before later registration refusals at L124–159;
installDRWAPhaseDrivers assigns producer pointers at L89 and registers
earlier operations before refusals at L117/L125/L132. Existing tests
TestQualCICovTheIngressInstallerStopsAtARefusedCancellation and
TestQualSP238TheIngressInstallerStopsAtARefusedEnrolment explicitly pin
the partial registration, and TestQualSP238PhaseDriversInstallationRefusesAnUnusableComposition
pins refusal before a presenter is returned. This is distinct from a
ledger write or published node, and F5 does not claim every late return
has no installed intermediate object. Correcting construction atomicity
if required is a production-behaviour change outside this tests-only task;
it is referred to the owner/coordinator for review.

The baseline and final gate keep the same source denominator. No test
mutates private state to manufacture an impossible intermediate state, no
guard is removed and no coverage rule is changed. The unreachable returns
remain visible to the gate.
