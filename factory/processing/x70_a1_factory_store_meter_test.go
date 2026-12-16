package processing

import (
	"sync"
	"testing"

	stateChange "github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	accountFactory "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/evictionWaitingList"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/state"
	testcommonStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// The collector observes the same metachain AccountsDB that the factory
// installs. It forwards to the disabled collector used by the original
// integrationtests.CreateAccountsDB; only test observation differs.
type x70A1StoreWork struct {
	reads, readBytes, writes, writtenBytes uint64
	accountReads, accountWrites            uint64
}

type x70A1StoreMeter struct {
	state.StateAccessesCollector
	mu     sync.Mutex
	active bool
	work   x70A1StoreWork
}

func (m *x70A1StoreMeter) AddStateAccess(access *stateChange.StateAccess) {
	m.StateAccessesCollector.AddStateAccess(access)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return
	}
	if access.Operation != stateChange.GetDataTrieValue {
		switch access.Type {
		case stateChange.Read:
			m.work.accountReads++
		case stateChange.Write:
			m.work.accountWrites++
		}
	}
	for _, change := range access.DataTrieChanges {
		switch change.Type {
		case stateChange.Read:
			m.work.reads++
			m.work.readBytes += uint64(len(change.Val))
		case stateChange.Write:
			m.work.writes++
			m.work.writtenBytes += uint64(len(change.Key) + len(change.Val))
		}
	}
}

func (m *x70A1StoreMeter) IsInterfaceNil() bool { return m == nil }

func (m *x70A1StoreMeter) begin() {
	m.mu.Lock()
	m.work, m.active = x70A1StoreWork{}, true
	m.mu.Unlock()
}

func (m *x70A1StoreMeter) end() x70A1StoreWork {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active = false
	return m.work
}

func x70A1NewMeteredAccountsDB(t *testing.T) (*state.AccountsDB, *x70A1StoreMeter) {
	t.Helper()
	return x70A1NewMeteredAccountsDBHasher(t, integrationtests.TestHasher)
}

func x70A1NewMeteredAccountsDBHasher(t *testing.T, routeHasher hashing.Hasher) (*state.AccountsDB, *x70A1StoreMeter) {
	t.Helper()
	// Match integrationtests.CreateInMemoryShardAccountsDB's constructor
	// exactly, including trie, snapshot and pruning settings. The only
	// changed argument is the forwarding state-access collector.
	meter := &x70A1StoreMeter{StateAccessesCollector: stateDisabled.NewDisabledStateAccessesCollector()}
	flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
	ewl, err := evictionWaitingList.NewMemoryEvictionWaitingList(evictionWaitingList.MemoryEvictionWaitingListArgs{
		RootHashesSize: 100, HashesSize: 10000,
	})
	require.NoError(t, err)
	args := testcommonStorage.GetStorageManagerArgs()
	args.MainStorer = integrationtests.CreateMemUnit()
	args.Marshalizer = integrationtests.TestMarshalizer
	args.Hasher = routeHasher
	trieStorage, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(trieStorage, integrationtests.TestMarshalizer, routeHasher,
		flags, integrationtests.MaxTrieLevelInMemory)
	require.NoError(t, err)
	spm, err := storagePruningManager.NewStoragePruningManager(ewl, 10)
	require.NoError(t, err)
	creator, err := accountFactory.NewAccountCreator(accountFactory.ArgsAccountCreator{
		Hasher: routeHasher, Marshaller: integrationtests.TestMarshalizer,
		EnableEpochsHandler: flags, StateAccessesCollector: meter,
	})
	require.NoError(t, err)
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{
		ProcessingMode: common.Normal, Marshaller: integrationtests.TestMarshalizer,
		AddressConverter: &testscommon.PubkeyConverterMock{}, ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{},
		StateMetrics: &testStorage.StateMetricsStub{}, AccountFactory: creator,
		ChannelsProvider:   iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(),
		LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(),
		StateStatsHandler:  statistics.NewStateStatistics(),
	})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: tr, Hasher: routeHasher, Marshaller: integrationtests.TestMarshalizer,
		AccountFactory: creator, StoragePruningManager: spm,
		AddressConverter: &testscommon.PubkeyConverterMock{}, SnapshotsManager: snapshots,
		StateAccessesCollector: meter,
	})
	require.NoError(t, err)
	return db, meter
}
