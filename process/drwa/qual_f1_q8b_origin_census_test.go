package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Every file admitted to the native carrier-funding census is classified
// here, independently of the OPEN reader. The existing census scans the
// actual production tree and fails on unlisted funding users. A new user
// therefore needs both a native funding review and a Q8b origin disposition.
func TestQualF1Q8bFundingOriginCensus(t *testing.T) {
	classes := map[string]string{
		"orderedBatchExecution.go":                            "SP2-47 unwired private retained value source/destination join; historical value evidence and actual value-origin inventory required before installation",
		"valueEffectCompletion.go":                            "SP2-46 unwired private retained value completion; historical value evidence required; no new origin",
		"directHolderNativeOwner.go":                          "SP2-50 classified original source accounting for DIRECT_TRANSFER/DIRECT_BATCH; actual typed source transport and historical origin evidence remain required; no pre-OPEN value origin or installation credited",
		"nativeDirectFTSource.go":                             "SP2-50 classified original source accounting and immutable retained funding readback; actual source historical inventory remains required; no pre-OPEN origin credited",
		"nativeDirectFTRecipientTerminal.go":                  "SP2-50 classified recipient retained price/resource and application consumer; not a source origin or terminal admission",
		"nativeDirectFTSourceCompletion.go":                   "SP2-50 classified source terminal accounting consumer; no new origin or pre-OPEN completion credited",
		"paidTerminalValueHistory.go":                         "P3-C9-TERMINAL-X36 read-only paid terminal history and funding check; no value origin, funding reservation or pre-OPEN effect credited",
		"nativeDirectFTRecipientRefund.go":                    "C2-J U13 destination refund result consumer; no new source origin or pre-OPEN completion credited",
		"nativeDirectFTRecipientResources.go":                 "C2-J U13 retained recipient funding and resource reader; no new origin or reservation",
		"nativeDirectFTSourceCarrierOwner.go":                 "C2-J U13 classified original source effect persistence; historical value-origin inventory remains required before installation",
		"nativeDirectFTTerminalEconomics.go":                  "C2-J U13 terminal economic evidence consumer; no new origin or pre-OPEN completion credited",
		"nativeRecipientHeldTrie.go":                          "SP2-44 existing native recipient same-S protected item acquisition; read-only, not an origin",
		"nativeRecipientOriginal.go":                          "SP2-44 independent same-S retained funding comparison; read-only, not an origin or terminal effect",
		"rootGasPhaseAck.go":                                  "X43 C8 canonical root ACK gas callback; no token value origin or OPEN credit",
		"rootGasPhaseOwner.go":                                "X43 C8 conditional selected-original gas phase; no token value origin or OPEN credit",
		"rootNativePhaseCarrier.go":                           "X43 C8 source-to-shard root replica spends retained gas; no token value origin or OPEN credit",
		"rootPaidAckCarrier.go":                               "X43 C8 protected canonical root ACK credit; no token value origin or OPEN credit",
		"rootStartFundingOwner.go":                            "X43 withdrawn native-asset escrow is refusal-only; no value origin or funding reservation",
		"../../factory/processing/drwaEmergencySources.go":    "X46 conditional protected emergency driver installer; no token value origin or OPEN credit",
		"../../factory/processing/drwaRootStartFunding.go":    "X43 withdrawn escrow attachment and conditional root gas phase installer; no token value origin or OPEN credit",
		"carrierFunding.go":                                   "funding owner, not a token effect origin",
		"carrierEmergencyReserve.go":                          "X46 U08 same funding owner retains prepaid token-head gas custody and exact settlement; the head's historical origin still requires canonical finality and every shard ACK",
		"emergencyNativeInstall.go":                           "X46 U08 conditional installation reads the selected price and bounds destination work; the same funding owner remains sole writer, with no new origin or OPEN credit",
		"carrierPricing.go":                                   "pricing owner, not an origin",
		"nativeResourceAccounting.go":                         "SP2-79 read-only native resource observation on pricing owner; no new origin, reserve, admission or effect",
		"registryCarrierFunding.go":                           "RegistryDeltaCarrierClass: terminal/redrive only",
		"registryRegistration.go":                             "RegistrationEffectsOwner: registry origin",
		"nativeClassification.go":                             "protected ingress installer",
		"adminEffectOrigin.go":                                "SP2-32/38 administrative origin, historical index required",
		"adminEffectDestination.go":                           "administrative target, not an origin",
		"lifecycleSealOrigin.go":                              "LifecycleSealOrigin: SETUP_SEALED and OPEN",
		"activationStateOrigin.go":                            "ActivationStateOrigin: activation",
		"bootstrapStateOrigin.go":                             "BootstrapStateOrigin: bootstrap",
		"setupControlCompletion.go":                           "read-only completion",
		"emergencyReplication.go":                             "X46 U08 protected prepaid emergency origin, exact historical index and terminal shard ACKs required before OPEN credit",
		"emergencySourceIngress.go":                           "X46 U08 selected original payer and price gate; no independent effect origin or OPEN credit",
		"emergencyOutcome.go":                                 "X46 U08 canonical shard ACK and retained completion charge; no independent effect origin or OPEN credit",
		"setupOrigin.go":                                      "SetupOrigin: readiness, preseal admin, quiescence",
		"burnForAllReadiness.go":                              "SP2-33 registration admin through AdminEffects",
		"registrationCandidate.go":                            "51afdb4e02 SP2-21 AR-18 Q04-R1: ErrCarrierFunding error identity and diagnostic name only; no funding operation, value origin or effect",
		"terminalAdminCompletedStep.go":                       "5392f2f8e8 (carry dacdb37b44), SP2-61 private, uninstalled completed-step reader: existing read-only terminal funding receipt check; ErrCarrierFunding classification adds no origin, reservation or effect",
		"registrationEffectsOwner.go":                         "RegistrationEffectsOwner: registry outcome/redrive",
		"emergencyHistory.go":                                 "X46 U08 retained history of the existing protected emergency origin; no new origin or OPEN credit",
		"emergencyFirstHead.go":                               "SP2-54 read-only first-head admission check; no origin, reservation or OPEN credit",
		"emergencyCallbackReadiness.go":                       "X46 U08 read-only callback readiness gate; no origin, reservation or OPEN credit",
		"activationIngress.go":                                "activation ingress into ActivationStateOrigin; no independent origin",
		"setupNativeEmergency.go":                             "installer",
		"setupOperations.go":                                  "SETUP_SEALED/OPEN lease driver of LifecycleSealOrigin; read-only funding preflight, no new origin",
		"setupAdminMutationFence.go":                          "read-only completion",
		"setupNativePreSeal.go":                               "read-only completion",
		"setupOpenControlEvidence.go":                         "read-only completion",
		"setupPreSealAdmin.go":                                "read-only completion",
		"adminEffectAnswer.go":                                "administrative leg answer reader; evidence only, no origin or acknowledgement",
		"adminEffectHistory.go":                               "read-only pre-OPEN administrative history inventory; no new origin or OPEN credit",
		"nativeDirectFTSourceEconomics.go":                    "classified native source fee and retained-leg reader; no new origin, reservation or pre-OPEN effect credited",
		"nativeDirectFTSourceTerminal.go":                     "classified source terminal dispatcher; no new origin or pre-OPEN completion credited",
		"nativeDirectFTSuccessCompletionHost.go":              "classified success terminal consumer; read-only retained funding check; no new origin or pre-OPEN completion credited",
		"nativeDirectFTRefundCompletionHost.go":               "classified refund terminal consumer; read-only retained funding check; no new origin or pre-OPEN completion credited",
		"nativeDirectFTRecipientCredit.go":                    "classified recipient credit consumer; read-only funding binding; not a source origin or terminal admission",
		"setupFirstOpenValueQuiescence.go":                    "read-only quiescence binding; no origin, reservation or OPEN credit",
		"../../factory/processing/drwaPhaseDrivers.go":        "installer",
		"../../factory/processing/drwaSetup.go":               "installer",
		"../../factory/processing/drwaFinalityImport.go":      "installer",
		"../../factory/processing/drwaEmergencyRoute.go":      "selected emergency pricing installer on the existing CarrierFunding owner; no new origin or OPEN credit",
		"../../factory/processing/drwaBurnReadiness.go":       "installer",
		"../../factory/processing/drwaRegistrationEffects.go": "installer",
		"../../factory/processing/drwaLifecycleSeal.go":       "installer",
	}
	require.Len(t, classes, len(sp279FundingUsers))
	for file := range sp279FundingUsers {
		require.NotEmpty(t, classes[file], "unclassified Q8b funding user: %s", file)
	}
	// Run the underlying production-tree census as part of this proof too.
	TestQualSP279NoPathOfThisRowUsesTheTwoBlurredUpstreamFunctions(t)
}
