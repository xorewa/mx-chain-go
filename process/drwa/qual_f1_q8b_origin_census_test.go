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
		"nativeRecipientHeldTrie.go":                          "SP2-44 existing native recipient same-S protected item acquisition; read-only, not an origin",
		"nativeRecipientOriginal.go":                          "SP2-44 independent same-S retained funding comparison; read-only, not an origin or terminal effect",
		"carrierFunding.go":                                   "funding owner, not a token effect origin",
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
		"emergencyReplication.go":                             "SP2-54 emergency origin, historical index required",
		"setupOrigin.go":                                      "SetupOrigin: readiness, preseal admin, quiescence",
		"burnForAllReadiness.go":                              "SP2-33 registration admin through AdminEffects",
		"registrationCandidate.go":                            "51afdb4e02 SP2-21 AR-18 Q04-R1: ErrCarrierFunding error identity and diagnostic name only; no funding operation, value origin or effect",
		"terminalAdminCompletedStep.go":                       "5392f2f8e8 (carry dacdb37b44), SP2-61 private, uninstalled completed-step reader: existing read-only terminal funding receipt check; ErrCarrierFunding classification adds no origin, reservation or effect",
		"registrationEffectsOwner.go":                         "RegistrationEffectsOwner: registry outcome/redrive",
		"../../factory/processing/drwaFinalityImport.go":      "installer",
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
