package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A labelled native genesis-storage component: two native adapters use
// the same actual content-addressed storage, just as the native genesis
// factory creates other-shard genesis accounts. This is not an applied
// plane receipt, accepted network finality or an INITIAL admission.
func TestQualF2Owner210ShardRetainedNetworkGenesis(t *testing.T) {
	cfg, backing := qualContainmentArgs(t)
	meta, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	metaStore := &qualNativeStore{AccountsAdapter: meta, backing: backing}
	boundary, err := NewRollbackContainment(metaStore)
	require.NoError(t, err)
	minimum := qualDRWADevelopmentMinimumGenesis(t)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: metaStore}).provisionMinimumGenesis(minimum)
	}))
	genesisRoot, err := metaStore.Commit()
	require.NoError(t, err)

	localCfg, _ := qualContainmentArgs(t, backing)
	local, err := state.NewAccountsDB(localCfg)
	require.NoError(t, err)
	localStore := &qualNativeStore{AccountsAdapter: local, backing: backing}
	putOrdinary := func(store state.AccountsAdapter) {
		account, e := store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-local-genesis-fixture"), []byte("local")))
		require.NoError(t, store.SaveAccount(account))
	}
	putOrdinary(localStore)
	localRoot, err := localStore.Commit()
	require.NoError(t, err)
	require.NotEqual(t, genesisRoot, localRoot)

	chainID := []byte("labelled-native-genesis-storage")
	args := ArgsFinalityImport{SelfShardID: 1, Marshaller: cfg.Marshaller, Hasher: cfg.Hasher}
	deployment := f2InitialDeploymentFixture(t, args, &block.MetaBlock{RootHash: genesisRoot}, chainID)
	domain := deployment.Domain()
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	args.MetaControlInitial = &ArgsMetaControlInitial{
		Minimum: config.DRWAMinimumGenesis{
			ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
			MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes,
		},
		DomainSource: func() []byte { return domain },
		ChainID:      bytes.Clone(chainID),
	}
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	makeOwner := func(store state.AccountsAdapter) *FinalityImport {
		codec, e := newRegistrationRecords(store, cfg.Marshaller, cfg.Hasher, 4096)
		require.NoError(t, e)
		inputs := args
		inputs.Accounts = store
		return &FinalityImport{args: inputs, holderPrior: &holderPriorReader{
			codec: codec, flags: flags, shard: 1, trieDepth: 5,
		}}
	}
	candidate := NativeInitialPlaneBinding{Shard: 1, Domain: deployment.Domain(),
		GenesisHash: deployment.GenesisHash(), GenesisRoot: genesisRoot}
	owner := makeOwner(localStore)
	observed, err := owner.bindNativeShardNetworkGenesis(candidate)
	require.NoError(t, err)
	plane := append([]byte("NORMAL"), make([]byte, 8)...)
	plane = append(plane, minimum.releaseDigest[:]...)
	require.Equal(t, cfg.Hasher.Compute(string(plane)), observed.InitialCommitment)
	require.Empty(t, candidate.InitialCommitment)
	require.ErrorIs(t, owner.VerifyNativeShardInitialPlane(nil, HolderAppliedPlaneBinding{}), ErrFinalityImport)

	t.Run("local genesis before unavailable independent history", func(t *testing.T) {
		// Both actual genesis stores already exist. The ordinary local
		// chain owns its own committed header; no INITIAL history is supplied.
		prehistory := makeOwner(localStore)
		chain, e := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
		require.NoError(t, e)
		localGenesis := &block.Header{ShardID: candidate.Shard, RootHash: localRoot}
		localHash, e := core.CalculateHash(cfg.Marshaller, cfg.Hasher, localGenesis)
		require.NoError(t, e)
		require.NoError(t, chain.SetGenesisHeader(localGenesis))
		chain.SetGenesisHeaderHash(localHash)
		prehistory.args.HolderPriorChain = chain
		prehistory.holderPrior.chain = chain
		history := &f2InitialHistoryUnavailable{FinalityEvidenceSource: &sp222Source{}}
		prehistory.args.Source = history
		before, journal := qualSP224State(t, localStore)
		metaBefore, metaJournal := qualSP224State(t, metaStore)

		// Accepted control covers only both native genesis reads, not
		// independent history, own-shard applicability, or authorization.
		bound, e := prehistory.bindNativeShardNetworkGenesis(candidate)
		require.NoError(t, e)
		require.True(t, observed.equal(bound))
		require.NoError(t, prehistory.verifyNativeShardInitialLocalGenesis(bound))
		require.Zero(t, history.canonicalCalls)
		require.Zero(t, history.calls)

		// With both prerequisites intact, the independent history owner
		// alone refuses. The observed binding must be the local readback.
		require.ErrorIs(t, prehistory.verifyNativeInitialPlane(nil, candidate), errF2PriorUnavailable)
		require.Equal(t, 1, history.canonicalCalls)
		require.Equal(t, 1, history.calls)
		require.True(t, bound.equal(history.canonicalBinding))
		require.True(t, bound.equal(history.binding))

		// Change one prerequisite at a time, retaining the same ordinary
		// fixture. Each refusal must precede either history observation.
		initial := prehistory.args.MetaControlInitial
		prehistory.args.MetaControlInitial = nil
		e = prehistory.verifyNativeInitialPlane(nil, candidate)
		prehistory.args.MetaControlInitial = initial
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Equal(t, 1, history.canonicalCalls)
		require.Equal(t, 1, history.calls)

		chain.SetGenesisHeaderHash(nil)
		e = prehistory.verifyNativeInitialPlane(nil, candidate)
		chain.SetGenesisHeaderHash(localHash)
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Equal(t, 1, history.canonicalCalls)
		require.Equal(t, 1, history.calls)

		require.NoError(t, prehistory.verifyNativeShardInitialLocalGenesis(bound))
		require.ErrorIs(t, prehistory.verifyNativeInitialPlane(nil, candidate), errF2PriorUnavailable)
		require.Equal(t, 2, history.canonicalCalls)
		require.Equal(t, 2, history.calls)
		after, afterJournal := qualSP224State(t, localStore)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		metaAfter, metaAfterJournal := qualSP224State(t, metaStore)
		require.Equal(t, metaBefore, metaAfter)
		require.Equal(t, metaJournal, metaAfterJournal)
	})

	// The native view can be reopened without inventing a second genesis
	// record. Readability, root and ordinary local bytes survive this fixture.
	reopened := qualSP224Reopen(t, localStore)
	owner = makeOwner(reopened)
	after, err := owner.bindNativeShardNetworkGenesis(candidate)
	require.NoError(t, err)
	require.True(t, observed.equal(after))
	gotRoot, err := reopened.RootHash()
	require.NoError(t, err)
	require.Equal(t, localRoot, gotRoot)
	require.Zero(t, reopened.JournalLen())

	// A valid different local store cannot stand in for a missing retained
	// meta trie, and the same accepted metadata cannot supply missing bytes.
	otherCfg, otherBacking := qualContainmentArgs(t)
	other, err := state.NewAccountsDB(otherCfg)
	require.NoError(t, err)
	otherStore := &qualNativeStore{AccountsAdapter: other, backing: otherBacking}
	putOrdinary(otherStore)
	_, err = otherStore.Commit()
	require.NoError(t, err)
	_, err = makeOwner(otherStore).bindNativeShardNetworkGenesis(candidate)
	require.Error(t, err)
	wrong := candidate.clone()
	wrong.GenesisRoot = bytes.Clone(localRoot)
	_, err = owner.bindNativeShardNetworkGenesis(wrong)
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = (*FinalityImport)(nil).bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	configured := owner.args.MetaControlInitial
	owner.args.MetaControlInitial = nil
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	owner.args.MetaControlInitial = configured
	configured.ChainID = []byte("different labelled chain")
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	configured.ChainID = chainID
	original := configured.Minimum
	configured.Minimum.MaxEverTokens++
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	configured.Minimum = original
	supplied := candidate.clone()
	supplied.InitialCommitment = bytes.Clone(observed.InitialCommitment)
	_, err = owner.bindNativeShardNetworkGenesis(supplied)
	require.ErrorIs(t, err, ErrFinalityImport)
	configured.DomainSource = nil
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	reads := 0
	configured.DomainSource = func() []byte {
		reads++
		if reads > 1 {
			return nil
		}
		return domain
	}
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, 2, reads)
	configured.DomainSource = func() []byte { return domain }
	domain = nil
	_, err = owner.bindNativeShardNetworkGenesis(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
}
