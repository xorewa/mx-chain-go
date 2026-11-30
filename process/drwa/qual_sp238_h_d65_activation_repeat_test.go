package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS item 65 (Part A L5461: "retries reuse the same object/version/hash
// and are idempotent"). Once a shard has applied the activation state of a
// token, only the EXACT applied call is a retry of it: the same record, body,
// materials and argument count, answered Ok with nothing written. Any other
// call - a material missing, another last material, an extra argument - is
// not a retry: it is refused (ErrActivationState, an ordinary denial) with
// nothing journalled and the store as it was, asserted BEFORE any revert.
func TestQualSP238AShardAcknowledgesOnlyTheExactAppliedActivationCall(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	output := &vmcommon.VMOutput{}
	_, err := r.origin.Replicate(output, r.e.token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, arguments := sp238Arguments(t, legs[1])
	require.Greater(t, len(arguments), 5, "the call carries materials")
	s := r.chain.shards[1]
	function := r.owners[1].Function()
	applied, err := function.ProcessBuiltinFunction(nil, nil, r.call(1, arguments...))
	require.NoError(t, err, "the full call applies")
	require.Equal(t, vmcommon.Ok, applied.ReturnCode)
	_, err = s.store.Commit()
	require.NoError(t, err)

	untouched := func(label string, args [][]byte, wantOk bool) {
		t.Helper()
		root, journal := qualSP224State(t, s.store)
		out, e := function.ProcessBuiltinFunction(nil, nil, r.call(1, args...))
		after, afterJournal := qualSP224State(t, s.store)
		require.Equal(t, journal, afterJournal, "%s: nothing journalled", label)
		require.Equal(t, root, after, "%s: no write", label)
		if wantOk {
			require.NoError(t, e, label)
			require.Equal(t, vmcommon.Ok, out.ReturnCode, label)
			return
		}
		require.ErrorIs(t, e, ErrActivationState, label)
		require.Nil(t, out, label)
	}
	clone := func() [][]byte { return append([][]byte(nil), arguments...) }

	untouched("control: the exact applied call again", clone(), true)
	untouched("a material missing", clone()[:len(arguments)-1], false)
	another := clone()
	another[len(another)-1] = []byte("another material")
	untouched("another last material", another, false)
	untouched("an extra argument", append(clone(), []byte("an extra argument")), false)
	first := clone()
	first[4] = []byte("another first material")
	untouched("another first material", first, false)
}
