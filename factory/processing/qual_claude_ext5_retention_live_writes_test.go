package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// qualExt5ExecutingStorer is the node's trie storage while the Supernova
// headers executor runs: once armed, the first trie-node read made by the
// registry retention read lets the executor write to the live adapter
// (an uncommitted account update, as during ProcessBlockProposal).
type qualExt5ExecutingStorer struct {
	storage.Storer
	armed   bool
	execute func()
}

func (s *qualExt5ExecutingStorer) Get(key []byte) ([]byte, error) {
	if s.armed {
		s.armed = false
		s.execute()
	}
	return s.Storer.Get(key)
}

// EXT-5, guard class (drwaRegistryOriginRetention.go:120-122 on 095c1e2):
// the registry retention read runs from the block-commit path, concurrently
// with execution on the live adapter (a V3 CommitBlock takes no busy flag,
// process/block/shardblock.go:1287). On 095c1e2 the reader's read-only guard
// compares the live adapter and refuses the settled snapshot; with the
// reader's own adapter the same read succeeds.
func TestQualClaudeExt5RetentionReadIgnoresExecutorWrites(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	executing := &qualExt5ExecutingStorer{Storer: testscommon.CreateMemUnit()}
	args := storageMock.GetStorageManagerArgs()
	args.MainStorer, args.Marshalizer, args.Hasher = executing, mar, hasher
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(manager, mar, hasher, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	creator, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: hasher, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	accounts, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: hasher, Marshaller: mar, AccountFactory: creator,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector})
	require.NoError(t, err)
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, accounts, records, retainedBytes, newRecordsPerEpoch)
	pcf, accounts, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts)
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = qualWindowTimeFlags()
	o := &qualT4Owner{t: t, accounts: accounts}
	o.mar, o.hasher = pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher()
	root, err := accounts.RootHash()
	require.NoError(t, err)
	o.frontier, o.frontierHash = qualT4Frontier(o, root)
	o.nonce, o.selected = o.frontier.Nonce, o.frontierHash
	fork := &processMocks.ForkDetectorStub{GetHighestSettledBlockInfoCalled: func() (uint64, []byte) { return o.nonce, o.selected }}
	handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, fork)
	require.NoError(t, err)
	importer := handler.(*drwa.FinalityImport)
	o.source = importer.EvidenceRetention().(*drwaFinalityEvidence)
	registry := pcf.drwaShardRegistrySource.(*drwa.ShardRegistry)
	require.NoError(t, importer.BindRegistrySettlement(registry, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens))
	require.NotNil(t, o.source.registryOrigins)

	executed := false
	executing.execute = func() {
		account, loadErr := accounts.LoadAccount([]byte("labelled-executor-account-0000000"))
		require.NoError(t, loadErr)
		require.NoError(t, accounts.SaveAccount(account))
		executed = true
	}
	journal := accounts.JournalLen()
	executing.armed = true
	through, origins, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	executing.armed = false
	require.True(t, executed, "the executor wrote to the live adapter during the read")
	require.Greater(t, accounts.JournalLen(), journal)
	require.NoError(t, err, "executor writes to the live adapter are not a registry read refusal")
	require.EqualValues(t, 2, through)
	require.NotNil(t, origins)
	require.NoError(t, accounts.RevertToSnapshot(journal))
}

// qualT4Frontier is the settled header of newQualT4Owner, notarizing the
// genuine registry root as its last execution result.
func qualT4Frontier(o *qualT4Owner, root []byte) (*block.HeaderV3, []byte) {
	frontier := &block.HeaderV3{ShardID: 1, Nonce: 3, Round: 3, Epoch: 12, TimestampMs: 1101,
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 2,
			HeaderHash: o.hasher.Compute("labelled ordinary preceding result"), RootHash: root}}}
	_, hash := o.encode(frontier)
	return frontier, hash
}
