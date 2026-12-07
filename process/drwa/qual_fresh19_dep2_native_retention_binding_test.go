package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Construction and readback only. The original local application owner has
// produced the record; the missing history/role supplier is not simulated.
func TestQualFresh19RegistrationRetentionNativeBinding(t *testing.T) {
	w := sp233New(t, true)
	typeLegs, _ := w.open(core.FungibleESDT)
	_, err := w.meta.store.Commit()
	require.NoError(t, err)
	shard := w.shards[0]
	_, err = shard.deliver(typeLegs[0])
	require.NoError(t, err)
	root := shard.commit()
	require.Zero(t, shard.store.JournalLen())

	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	observer := &registrationAckSourceObserver{}
	source := &registrationAckApplicationTestSource{sp222Source: &sp222Source{}, registrationAckSourceObserver: observer}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: shard.store, Marshaller: mar, Hasher: hasher, SelfShardID: shard.id,
		Source: source, RecipientEvidenceBytes: 65536, RecipientProofFlags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), RecipientProofTrieDepth: 5,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{}, Integrity: &canonicalTestIntegrity{},
		Exclusions: exclusions, MaxRecordBytes: 4096, Activation: func(uint32, uint64) error { return ErrRegistrationAckUnavailable }})
	require.NoError(t, err)
	// This labelled unavailable finality supplier never produces coordinates.
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: func() common.BlockInfo { return nil }}
	wrapper, err := state.NewAccountsDBApi(shard.store, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	selection, err := NewRegistrationAckShardSelection(shard.function, owner, repo, provider)
	require.NoError(t, err)
	require.ErrorIs(t, selection.BindNativeApplicationRetention(""), ErrRegistrationAckUnavailable)
	require.Nil(t, owner.registrationApplication)
	require.NoError(t, selection.BindNativeApplicationRetention(t.TempDir()))
	binding := owner.registrationApplication
	require.NotNil(t, binding)
	require.Same(t, binding, shard.function.registrationApplication)
	require.ErrorIs(t, selection.BindNativeApplicationRetention(t.TempDir()), ErrRegistrationAckUnavailable)
	require.Same(t, binding, owner.registrationApplication)
	require.Same(t, binding, shard.function.registrationApplication)
	// A writable temporary directory is not an admitted native role.
	require.ErrorIs(t, binding.authorize(), ErrRegistrationAckUnavailable)
	require.Nil(t, observer.selected)
	require.Empty(t, source.asked)
	require.Equal(t, root, shard.root())
	require.Zero(t, shard.store.JournalLen())
}
