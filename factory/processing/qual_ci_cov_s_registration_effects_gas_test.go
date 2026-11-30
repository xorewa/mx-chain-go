package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): LANE E's newDRWARegistrationEffects 5/6, tested by Lane S at
// Claude A's direction. The uncovered statement is L34, the body of the
// effects owner's Gas callback - the acknowledgment gas a registration names
// itself when no funding owner funded its member leg
// (process/drwa/registryRegistration.go L295-301). The factory gives the
// value 0, and a registration that would need it is refused (L299-301): the
// factory names no fallback gas. On a factory-built node the funding owner is
// installed beside the effects owner, so a successful registration takes its
// gas from the funding (Lane E's TestQualSP238ARegistrationTransactionSucceeds
// OnAFactoryBuiltMetachain); this test holds the factory's own value.
func TestQualCICovTheFactoryGivesTheRegistrationEffectsNoFallbackGas(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	effects := r.w.owners.DRWARegistrationEffects()
	require.NotNil(t, effects)
	require.Zero(t, effects.AcknowledgmentGas(), "no fallback: a registration without funded gas is refused")
}
