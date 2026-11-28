package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The bootstrap proof verifier borrows the original operation: without an
// operation, without its containment owner, or on a verifier that has no
// store, nothing is verified and the provider is not asked.
func TestQualClosingBootstrapProofNeedsItsOperationAndOwner(t *testing.T) {
	c, boundary, source, context, provider, binding, raw, _ := qualBootstrapMechanicsFixture(t)
	require.NoError(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, qualVerifyBootstrapMechanics(c, op, boundary, source, context, provider, binding, raw)
	}))
	calls := provider.calls
	require.ErrorIs(t, qualVerifyBootstrapMechanics(c, nil, boundary, source, context, provider, binding, raw), errInvalidRegistrationRecord,
		"no operation")
	require.NoError(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		require.ErrorIs(t, qualVerifyBootstrapMechanics(c, op, nil, source, context, provider, binding, raw), errInvalidRegistrationRecord,
			"no containment owner")
		require.ErrorIs(t, qualVerifyBootstrapMechanics(&registrationApprovalCodec{}, op, boundary, source, context, provider, binding, raw),
			errInvalidRegistrationRecord, "a verifier without its store")
		return nil, nil
	}))
	require.Equal(t, calls, provider.calls, "the provider was not asked")
}

// Bootstrap proofs are verified on the metachain only: under the evaluated
// header of an execution shard the same request is refused before the
// provider is asked.
func TestQualClosingBootstrapProofIsRefusedUnderAShardHeader(t *testing.T) {
	store, records, _, _ := qualRecordStore(t)
	c, err := newRegistrationApprovalCodec(records, registrationApprovalBounds{4096, 2048, 64, 64, 8, 100})
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, store, 1, true)
	context, end := qualT42Install(t, hook, 1, 50)
	t.Cleanup(end)
	_, _, _, _, provider, binding, raw, _ := qualBootstrapMechanicsFixture(t)
	calls := provider.calls
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, qualVerifyBootstrapMechanics(c, op, boundary, hook, context, provider, binding, raw)
	})
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, calls, provider.calls)
}

// The admission and possession proofs likewise: under a shard header the
// request is refused before any of its inputs is read.
func TestQualClosingAdmissionProofIsRefusedUnderAShardHeader(t *testing.T) {
	f := qualScopedNew(t)
	reuse, _, _ := qualR3Fixture(t, 200)
	c, err := newRegistrationApprovalCodec(f.records.codec, reuse.bounds)
	require.NoError(t, err)
	f.context, err = f.clock.Begin(&block.HeaderV3{ShardID: 1, Epoch: 10, TimestampMs: 50})
	require.NoError(t, err)
	root, err := f.store.RootHash()
	require.NoError(t, err)
	provider := &qualStep1R2Provider{}
	err = f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, qualStep1R2Verify(c, op, f.records, f.context, provider, bootstrapAdmissionProofInput{}, []byte{1}, []byte{1})
	})
	require.ErrorIs(t, err, errScopedAdmission)
	require.Zero(t, provider.admission.calls+provider.pa.calls)
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}
