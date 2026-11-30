package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// The shared builders of the two records of the correction of DEFECTS 41
// and 46 (testscommon/drwaBuilders/registration.go: Standing, ExemptKey,
// ExemptRecord; their own grammar, no product import) give exactly what the
// product's writers write: the standing record the product's admission
// writes with an issuer's first decision in a scope, and the withdrawals'
// count record the product's genesis writes.
func TestQualSP238StandingAndExemptBuildersEqualTheProductsWriters(t *testing.T) {
	// The standing record, written by the product's admission.
	f := qualScopedNew(t)
	f.enroll(t)
	f.admit(t)
	hash := func(raw []byte) []byte { return blake2b.NewBlake2b().Compute(string(raw)) }
	identity, value := drwaBuilders.Standing(hash, []byte("fixture-domain"), f.scope, f.d.issuer)
	require.Equal(t, value, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"standing@"+string(identity)))
	require.Equal(t, core.ProtectedKeyPrefix+"DRWA@scopedAdmission@standing@", scopedAdmissionPrefix+"standing@")

	// The withdrawals' count, written by the product's genesis.
	db := qualGenesisAccounts(t, false)
	input, limits := qualStageAData(t)
	stage, err := PrepareInitialProgrammeGenesis(db, input, limits, nil, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 17)
	require.NoError(t, err)
	require.NoError(t, stage())
	account, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	written, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + drwaBuilders.ExemptKey))
	require.NoError(t, err)
	require.Equal(t, drwaBuilders.ExemptRecord(0, 0), written)
	require.Len(t, drwaBuilders.ExemptRecord(3, 4), 16)
}
