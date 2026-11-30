package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The SHARD's application of the replicated activation under every write and
// save fault of its store (the metachain's activation has this sweep; the
// shard's owner had not): the owner is built over a store that fails the
// n-th key write or the n-th account save. At every position the call
// returns the store's error and no output; after the native revert of the
// call the shard's state is as before. Then the same call without a fault
// writes the five kinds of record.
func TestQualSP238ShardActivationStateUnderEveryWriteAndSaveFault(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	token := r.e.token
	output := &vmcommon.VMOutput{}
	_, err := r.origin.Replicate(output, token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	const shard = uint32(0)
	_, arguments := sp238Arguments(t, legs[shard])
	s := r.chain.shards[shard]
	failure := errors.New("selected store fault")
	// The fault is installed inside the shard's own store, under the owner
	// and its dependency gate alike.
	fault, restore := sp238Faulted(s.store, failure)
	defer restore()
	owner := r.owners[shard]
	replicaKey := append([]byte(registrationActivationPrefix), token...)

	// The count of an undisturbed application, on a snapshot that is reverted.
	root, journal := qualSP224State(t, s.store)
	result, err := owner.Function().ProcessBuiltinFunction(nil, nil, r.call(shard, arguments...))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	writes, saves := fault.writes, fault.saves
	require.Greater(t, writes, 4, "at least the five kinds of record")
	require.Greater(t, saves, 0)
	require.NoError(t, s.store.RevertToSnapshot(journal))

	for n := 1; n <= writes+saves; n++ {
		fault.writes, fault.saves, fault.failWrite, fault.failSave = 0, 0, 0, 0
		if n <= writes {
			fault.failWrite = n
		} else {
			fault.failSave = n - writes
		}
		result, err = owner.Function().ProcessBuiltinFunction(nil, nil, r.call(shard, arguments...))
		require.ErrorIs(t, err, failure, "position %d", n)
		require.Nil(t, result, "position %d", n)
		require.NoError(t, s.store.RevertToSnapshot(journal), "position %d", n)
		after, _ := qualSP224State(t, s.store)
		require.Equal(t, root, after, "position %d: the shard's state as before", n)
		require.Empty(t, r.shardValue(shard, replicaKey), "position %d", n)
	}
	fault.writes, fault.saves, fault.failWrite, fault.failSave = 0, 0, 0, 0
	result, err = owner.Function().ProcessBuiltinFunction(nil, nil, r.call(shard, arguments...))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	require.NotEmpty(t, r.shardValue(shard, replicaKey))
	t.Logf("SP2-38_SHARD_WRITE_FAULTS the shard's application: %d key writes, %d account saves; each of the %d positions refused whole", writes, saves, writes+saves)
}
