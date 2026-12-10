package processing_test

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Local ordinary factory/creator composition with two real store adapters.
// The test does not establish exclusive scheduler ownership or admitted
// candidate correspondence; the block headers are local ordinary fixtures.
func TestQualBaseSP221OrdinaryFactoryProposalReadback(t *testing.T) {
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	args := componentsMock.GetProcessComponentsFactoryArgs(coordinator)
	stateArgs := componentsMock.GetStateFactoryArgs(args.CoreData, args.StatusCoreComponents)
	storage := dataRetriever.NewChainStorer()
	storage.AddStorer(dataRetriever.UserAccountsUnit, testscommon.CreateMemUnit())
	storage.AddStorer(dataRetriever.PeerAccountsUnit, testscommon.CreateMemUnit())
	stateArgs.StorageService = storage
	factory, err := stateComp.NewStateComponentsFactory(stateArgs)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	args.State = managed
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	_, err = pcf.Create()
	require.NoError(t, err)
	bp, _, err := pcf.NewBlockProcessor(
		&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{},
		&mock.EpochStartTriggerStub{}, &mock.BoostrapStorerStub{},
		&testscommon.ValidatorStatisticsProcessorStub{}, &mock.HeaderValidatorStub{},
		&mock.BlockTrackerStub{}, &mock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{},
		&testscommon.ScheduledTxsExecutionStub{}, &testscommon.ProcessedMiniBlocksTrackerStub{},
		&testscommon.ReceiptsRepositoryStub{}, &testscommon.BlockProcessingCutoffStub{},
		&testscommon.MissingTrieNodesNotifierStub{}, &testscommon.SentSignatureTrackerStub{},
		&processMocks.ExecutionManagerMock{},
	)
	require.NoError(t, err)
	canonical, proposal := managed.AccountsAdapter(), managed.AccountsAdapterProposal()
	require.NotSame(t, canonical, proposal)
	addr := bytes.Repeat([]byte{0x22}, 32)
	add := func(amount int64) []byte {
		a, err := canonical.LoadAccount(addr)
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(amount)))
		require.NoError(t, canonical.SaveAccount(a))
		root, err := canonical.Commit()
		require.NoError(t, err)
		return bytes.Clone(root)
	}
	read := func(a state.AccountsAdapter) *big.Int {
		x, err := a.GetExistingAccount(addr)
		require.NoError(t, err)
		return new(big.Int).Set(x.(state.UserAccountHandler).GetBalance())
	}
	first := add(12)
	require.NoError(t, proposal.RecreateTrie(holders.NewDefaultRootHashesHolder(first)))
	second := add(7)
	require.NotEqual(t, first, second)
	require.Equal(t, big.NewInt(12), read(proposal))
	require.Equal(t, big.NewInt(19), read(canonical))
	chain := args.Data.Blockchain()
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(nil, nil))
	chain.SetCurrentBlockHeaderHash(nil)
	proposed := &block.HeaderV3{Nonce: 2, Round: 2, ShardID: coordinator.SelfId()}
	require.ErrorIs(t, bp.OnProposedBlock(&block.Body{}, proposed, []byte("ordinary-local-proposal")), process.ErrNilHeaderHandler)
	root, err := proposal.RootHash()
	require.NoError(t, err)
	require.Equal(t, first, root)
	root, err = canonical.RootHash()
	require.NoError(t, err)
	require.Equal(t, second, root)
	require.Zero(t, proposal.JournalLen())
	require.Zero(t, canonical.JournalLen())
	previous := &block.Header{Nonce: 1, Round: 1, ShardID: coordinator.SelfId(), RootHash: second}
	previousHash, err := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), previous)
	require.NoError(t, err)
	require.NoError(t, chain.SetCurrentBlockHeaderAndRootHash(previous, second))
	chain.SetCurrentBlockHeaderHash(previousHash)
	require.NoError(t, bp.OnExecutedBlock(previous, second))
	proposed.PrevHash = previousHash
	proposedHash, err := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), proposed)
	require.NoError(t, err)
	require.NoError(t, bp.OnProposedBlock(&block.Body{}, proposed, proposedHash))
	root, err = proposal.RootHash()
	require.NoError(t, err)
	require.Equal(t, second, root)
	require.Equal(t, big.NewInt(19), read(proposal))
	root, err = canonical.RootHash()
	require.NoError(t, err)
	require.Equal(t, second, root)
	require.Zero(t, canonical.JournalLen())
	require.Zero(t, proposal.JournalLen())
}
