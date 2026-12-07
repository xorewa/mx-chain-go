package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Construction of the local observer only, with an empty local retention
// test supplier. No sealed role, application or authority is supplied.
func TestDep2RegistrationNativeRetentionBinding(t *testing.T) {
	n := newSP222Node(t, 0, true)
	args := n.imp.args
	args.Accounts = n.store
	args.RecipientEvidenceBytes = 65536
	args.RecipientProofTrieDepth = 5
	args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args.Activation = func(uint32, uint64) error { return ErrRegistrationAckUnavailable }
	coordinator, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	registry, err := NewShardRegistry(n.store, 0)
	require.NoError(t, err)
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{
		Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Classifier: registry, BuiltIns: nativeBuiltins.NewBuiltInFunctionContainer(),
		Shard: 0, ShardOf: coordinator.ComputeId, Domain: func() []byte { return nil }, RecordBytes: 4096,
	})
	require.NoError(t, err)
	root, journal := qualSP224State(t, n.store)
	repo := &stateMock.AccountsRepositoryStub{}
	provider := &testscommon.BlockInfoProviderStub{}
	withoutRetention, err := NewFinalityImport(args)
	require.NoError(t, err)
	unavailable, err := NewRegistrationAckShardSelection(destination, withoutRetention, repo, provider)
	require.NoError(t, err)
	require.ErrorIs(t, unavailable.BindNativeApplicationRetention(t.TempDir()), ErrRegistrationAckUnavailable)
	require.Nil(t, withoutRetention.registrationApplication)
	require.Nil(t, destination.registrationApplication)

	retention := &registrationAckApplicationTestSource{sp222Source: n.src, registrationAckSourceObserver: &registrationAckSourceObserver{}}
	args.Source = retention
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	selection, err := NewRegistrationAckShardSelection(destination, owner, repo, provider)
	require.NoError(t, err)
	require.ErrorIs(t, selection.BindNativeApplicationRetention(""), ErrRegistrationAckUnavailable)
	require.Nil(t, owner.registrationApplication)
	database := t.TempDir()
	require.NoError(t, selection.BindNativeApplicationRetention(database))
	require.Same(t, owner.registrationApplication, destination.registrationApplication)
	require.Same(t, retention, owner.registrationApplication.retention)
	require.Equal(t, database, owner.registrationApplication.local.database)
	require.Nil(t, owner.registrationApplication.terminal)
	require.ErrorIs(t, selection.BindNativeApplicationRetention(database), ErrRegistrationAckUnavailable)
	refs, err := retention.RegistrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, refs)
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
