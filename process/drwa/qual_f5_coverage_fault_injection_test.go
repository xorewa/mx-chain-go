package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// Fault injection at the existing writer seam: a collaborator has already
// installed its accumulator even though the classification owner has not.
// Inject through the actual writer setter, not by overwriting private
// fields. The outer installation must refuse the writer's refusal without
// replacing either owner or writer state and without retaining any bytes.
func TestQualF5RegistrationOpenEffectsRefusesPrematureWriterInstallation(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	f.owner.coordinator = &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}
	candidate := f.owner.current
	require.NotNil(t, candidate)
	require.Nil(t, f.owner.open)
	require.Nil(t, candidate.writer.open)
	makeAccumulator := func() *OpenEffects {
		open, err := NewOpenEffects(ArgsOpenEffects{Accounts: f.user,
			Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
		require.NoError(t, err)
		return open
	}
	premature, replacement := makeAccumulator(), makeAccumulator()
	require.NotSame(t, premature, replacement)
	require.NoError(t, candidate.writer.SetOpenEffects(premature))
	require.Nil(t, f.owner.open)
	require.Same(t, premature, candidate.writer.open)

	root, err := f.user.RootHash()
	require.NoError(t, err)
	journal := f.user.JournalLen()
	require.ErrorIs(t, f.owner.SetRegistrationOpenEffects(replacement), ErrInvalidRegistryRegistration)
	require.Nil(t, f.owner.open, "no owner installation after the writer refuses")
	require.Same(t, candidate, f.owner.current)
	require.Same(t, premature, candidate.writer.open, "no replacement or additional writer installation")
	after, err := f.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.user.JournalLen())
}
