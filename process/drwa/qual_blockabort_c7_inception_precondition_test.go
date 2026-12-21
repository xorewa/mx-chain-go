package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// V1b: the activation's C7 inception (NativeSetupInception.initialize, whose
// checks run only inside withWrite) is reached only when the ingress has an
// inception bound (activationIngress.go:237). Without one the activation never
// enters it (the complete activation of this harness:
// TestQualSP238ActivationFromTheOriginalTransaction), and an ingress that
// requires an inception but has none refuses at its first line, before any
// write: an ordinary denial, never vm.ErrDRWAExecution
// (activationIngress.go:128-130).
func TestQualV1bActivationRequiringAnUnboundInceptionIsAnOrdinaryDenial(t *testing.T) {
	sp238EntryNew(t, &sp238Entry{entryArgs: func(_ *sp238Entry, args *ArgsActivationIngress) {
		args.RequireNativeInception = true
		require.Nil(t, args.Inception)
	}}).refused("an activation ingress that requires an unbound C7 inception")
}
