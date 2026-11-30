package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): *MetaClassification.SetRegistrationOpenEffects 8/9. The
// uncovered return is L774-776, the open candidate's writer refusing an
// accumulator the owner itself accepted. MEASURED here as not reachable: the
// writer refuses (RegistryRegistration.SetOpenEffects) only when it already has
// one or when the accumulator is over another store than its own; its
// accumulator is set only by that method and by installNext, which copies the
// owner's (nativeClassification.go L346) - nil while the owner has none, the
// only state in which L773 is reached - and every candidate's writer is over
// m.stores[0], the store the owner checks at L770. Shown for the first
// candidate and for a later one. Evidence for the per-line proof (owner
// decision 114 item 1).
func TestQualCICovEveryCandidateWriterIsOverTheOwnersStoreWithoutAnAccumulator(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	f.owner.coordinator = &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}
	check := func(label string) {
		require.NotNil(t, f.owner.current, label)
		require.Same(t, f.owner.stores[0], f.owner.current.writer.state.accounts, "%s: the writer is over the owner's store", label)
		require.Nil(t, f.owner.current.writer.open, "%s: no accumulator while the owner has none", label)
		require.Nil(t, f.owner.open, label)
	}
	check("the first candidate")
	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	check("a later candidate")

	// So the owner's accept is the writer's accept: installed, then present on
	// the candidate and on every later one.
	own, err := NewOpenEffects(ArgsOpenEffects{Accounts: f.user, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, f.owner.SetRegistrationOpenEffects(own))
	require.Same(t, own, f.owner.current.writer.open)
	f.commit(t)
	require.NoError(t, f.owner.BeginExecution())
	require.Same(t, own, f.owner.current.writer.open, "copied by installNext")
}
