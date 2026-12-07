package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exactly-once application of the activation-state carrier on an execution
// shard (ActivationState, the DRWAActivationState built-in's owner). Its
// replica of the metachain's Activation record is keyed on the token; a
// repeat is accepted only when the record, the genesis CEB body and every
// material are the bytes already applied, and writes nothing.

type eoActivation struct {
	r         *sp238Replicated
	arguments [][]byte
	shard     uint32
}

func eoActivationNew(t *testing.T) *eoActivation {
	t.Helper()
	r := sp238ReplicatedNew(t, true)
	legs := sp232Transfers(r.initial)
	_, arguments := sp238Arguments(t, legs[1])
	return &eoActivation{r: r, arguments: arguments, shard: 1}
}

func (a *eoActivation) store() *qualNativeStore { return a.r.chain.shards[a.shard].store }

// apply runs one call as the shard's result processor does: everything the
// call wrote is reverted when it fails.
func (a *eoActivation) apply(t *testing.T, input *vmcommon.ContractCallInput) error {
	t.Helper()
	snapshot := a.store().JournalLen()
	_, err := a.r.owners[a.shard].Function().ProcessBuiltinFunction(nil, nil, input)
	if err != nil {
		require.NoError(t, a.store().RevertToSnapshot(snapshot))
	}
	return err
}

func (a *eoActivation) replica(t *testing.T) []byte {
	t.Helper()
	return a.r.shardValue(a.shard, append([]byte(registrationActivationPrefix), a.r.e.token...))
}

func TestQualExactlyOnceActivationStateDuplicateWritesNothing(t *testing.T) {
	a := eoActivationNew(t)
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)))
	_, err := a.store().Commit()
	require.NoError(t, err)
	replica := a.replica(t)
	require.NotEmpty(t, replica)
	eoUnchanged(t, a.store(), "the same call again", func() error { return a.apply(t, a.r.call(a.shard, a.arguments...)) })
	require.Equal(t, replica, a.replica(t))
}

func TestQualExactlyOnceActivationStateUnboundFieldsNeverApplyAgain(t *testing.T) {
	a := eoActivationNew(t)
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)))
	_, err := a.store().Commit()
	require.NoError(t, err)
	replica := a.replica(t)
	// The call's gas is not part of what was applied: the same application.
	more := a.r.call(a.shard, a.arguments...)
	more.GasProvided *= 4
	eoUnchanged(t, a.store(), "more gas", func() error { return a.apply(t, more) })
	for label, index := range map[string]int{
		"activation record re-encoded": 2,
		"genesis CEB body re-encoded":  3,
		"binding re-encoded":           1,
	} {
		changed := append([][]byte(nil), a.arguments...)
		changed[index] = eoReencoded(changed[index])
		eoRefused(t, a.store(), label, func() error { return a.apply(t, a.r.call(a.shard, changed...)) })
	}
	changed := append([][]byte(nil), a.arguments...)
	changed[2] = qualRecordFrame(a.r.e.token, a.r.e.r.ctx.intentID, []byte("Active"), qualA38Hash([]byte("another commitment")))
	eoRefused(t, a.store(), "another Activation record", func() error { return a.apply(t, a.r.call(a.shard, changed...)) })
	require.Equal(t, replica, a.replica(t))
}

func TestQualExactlyOnceActivationStateAfterRestart(t *testing.T) {
	a := eoActivationNew(t)
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)))
	root, err := a.store().Commit()
	require.NoError(t, err)
	require.NoError(t, a.store().RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	owner := a.r.owners[a.shard]
	fresh, err := NewActivationState(ArgsActivationState{Accounts: a.store(), Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: a.r.chain.meta.hasher, Shard: a.shard, Shards: 3, RecordBytes: 4096, Dependencies: owner.args.Dependencies})
	require.NoError(t, err)
	a.r.owners[a.shard] = fresh
	eoUnchanged(t, a.store(), "the same call after restart", func() error { return a.apply(t, a.r.call(a.shard, a.arguments...)) })
}

func TestQualExactlyOnceActivationStateAfterRollback(t *testing.T) {
	a := eoActivationNew(t)
	root, snapshot := eoState(t, a.store())
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)))
	require.NoError(t, a.store().RevertToSnapshot(snapshot))
	after, _ := eoState(t, a.store())
	require.Equal(t, root, after)
	require.Empty(t, a.replica(t))
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)), "exactly one later application")
	eoUnchanged(t, a.store(), "again after the later application", func() error { return a.apply(t, a.r.call(a.shard, a.arguments...)) })
	require.NotEmpty(t, a.replica(t))
}

func TestQualExactlyOnceActivationStateTwiceInOneBlock(t *testing.T) {
	a := eoActivationNew(t)
	require.NoError(t, a.apply(t, a.r.call(a.shard, a.arguments...)))
	eoUnchanged(t, a.store(), "the second in the same block", func() error { return a.apply(t, a.r.call(a.shard, a.arguments...)) })
	_, err := a.store().Commit()
	require.NoError(t, err)
	require.NotEmpty(t, a.replica(t))
}
