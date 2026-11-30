package vm

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	data "github.com/multiversx/mx-chain-core-go/data/stateChange"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	accountFactory "github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/evictionWaitingList"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/state"
	testcommonStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
)

// G11 (CASE_LIST.md, dca0d106...): a guardian operation acquires no DRWA key
// (Part A L2030), observed through the baseline's state-access collection
// (state.StateAccessesCollector, which the accounts DB and every account's
// data trie report to). qualSP218SRecorder is that collector recording every
// access it is given and doing nothing else; the accounts DB is
// integrationtests.CreateAccountsDB with the recorder in place of the
// disabled collector, nothing else differing.
//
// LIMIT: the DRWA node's classifier here is a stub that reads no state (it
// stands for the finalized registry import). So this shows that the hook's
// DRWA path for a guardian operation adds no state access; it does not show
// what the production registry classification reads.

type qualSP218SRecorder struct {
	state.StateAccessesCollector
	seen []string
}

func (r *qualSP218SRecorder) AddStateAccess(access *data.StateAccess) {
	line := fmt.Sprintf("%v|%x", access.GetType(), access.GetMainTrieKey())
	for _, change := range access.GetDataTrieChanges() {
		line += fmt.Sprintf("|%v:%x", change.GetType(), change.GetKey())
	}
	r.seen = append(r.seen, line)
}
func (r *qualSP218SRecorder) IsInterfaceNil() bool { return r == nil }

func qualSP218SAccountsDB(t *testing.T, enableEpochs common.EnableEpochsHandler, collector state.StateAccessesCollector) *state.AccountsDB {
	t.Helper()
	ewl, err := evictionWaitingList.NewMemoryEvictionWaitingList(evictionWaitingList.MemoryEvictionWaitingListArgs{RootHashesSize: 100, HashesSize: 10000})
	require.NoError(t, err)
	args := testcommonStorage.GetStorageManagerArgs()
	args.MainStorer = integrationtests.CreateMemUnit()
	args.Marshalizer = integrationtests.TestMarshalizer
	args.Hasher = integrationtests.TestHasher
	trieStorage, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(trieStorage, integrationtests.TestMarshalizer, integrationtests.TestHasher, enableEpochs, integrationtests.MaxTrieLevelInMemory)
	require.NoError(t, err)
	spm, err := storagePruningManager.NewStoragePruningManager(ewl, 10)
	require.NoError(t, err)
	accCreator, err := accountFactory.NewAccountCreator(accountFactory.ArgsAccountCreator{Hasher: integrationtests.TestHasher,
		Marshaller: integrationtests.TestMarshalizer, EnableEpochsHandler: enableEpochs, StateAccessesCollector: collector})
	require.NoError(t, err)
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{ProcessingMode: common.Normal, Marshaller: integrationtests.TestMarshalizer,
		AddressConverter: &testscommon.PubkeyConverterMock{}, ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{},
		StateMetrics: &testStorage.StateMetricsStub{}, AccountFactory: accCreator, ChannelsProvider: iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(),
		LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(), StateStatsHandler: statistics.NewStateStatistics()})
	require.NoError(t, err)
	adb, err := state.NewAccountsDB(state.ArgsAccountsDB{Trie: tr, Hasher: integrationtests.TestHasher, Marshaller: integrationtests.TestMarshalizer,
		AccountFactory: accCreator, StoragePruningManager: spm, AddressConverter: &testscommon.PubkeyConverterMock{}, SnapshotsManager: snapshots,
		StateAccessesCollector: collector})
	require.NoError(t, err)
	return adb
}

func TestQualSP218SGuardianOperationsAcquireNoDRWAKey(t *testing.T) {
	recorders := map[bool]*qualSP218SRecorder{}
	w := &qualSP218SWorld{}
	for _, on := range []bool{true, false} {
		recorders[on] = &qualSP218SRecorder{StateAccessesCollector: disabled.NewDisabledStateAccessesCollector()}
		ctx := qualSP218STxWith(t, on, recorders[on])
		if on {
			w.drwa = ctx
		} else {
			w.native = ctx
		}
	}
	qualSP218SWorldSeed(t, w)
	uid := []byte("synthetic-guardian-service")
	steps := []struct {
		name  string
		epoch uint32
		build func(uint64) *dataTransaction.Transaction
	}{
		{"set guardian", 1, qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SGuardian, uid}, 600_000, nil, false)},
		{"guard", 1 + EpochGuardianDelay, qualSP218SGuardianTx(core.BuiltInFunctionGuardAccount, nil, 600_000, nil, false)},
		{"set guardian co-signed", 1 + EpochGuardianDelay, qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SOther, uid}, 600_000, qualSP218SGuardian, false)},
		{"unguard co-signed", 1 + EpochGuardianDelay, qualSP218SGuardianTx(core.BuiltInFunctionUnGuardAccount, nil, 600_000, qualSP218SOther, false)},
	}
	for _, s := range steps {
		w.epoch(s.epoch)
		for _, r := range recorders {
			r.seen = nil
		}
		got, want := qualSP218SRun(t, w.drwa, s.build), qualSP218SRun(t, w.native, s.build)
		require.Equal(t, want.code, got.code, s.name)
		require.Equal(t, want.err, got.err, s.name)
		require.NotEmpty(t, recorders[true].seen, "%s: the collector saw the operation", s.name)
		require.Equal(t, recorders[false].seen, recorders[true].seen, "%s: the same collected stream on both nodes", s.name)
		for _, line := range recorders[true].seen {
			require.False(t, strings.Contains(strings.ToLower(line), strings.ToLower(fmt.Sprintf("%x", []byte("DRWA")))), "%s: no DRWA key: %s", s.name, line)
			require.False(t, bytes.Contains([]byte(line), []byte(fmt.Sprintf("%x", core.SystemAccountAddress))), "%s: the system account is not touched: %s", s.name, line)
		}
		t.Logf("SP2-18 G11 %s: code=%v, %d accesses, identical on both nodes", s.name, got.code, len(recorders[true].seen))
	}
}
