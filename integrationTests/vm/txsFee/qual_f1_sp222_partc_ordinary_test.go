package txsFee

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	testdb "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The ordinary native processor produces the SCR; the existing native result
// owner receives that exact output through its public add/save interfaces.
// Neither the result store nor a protected record is seeded by the test.
// The fixture is entirely in-process, with an explicit local handoff from the
// stock VM fixture's forwarder. It makes no consensus/finality claim.
func TestQualSP222OrdinaryNativePartC(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	epoch := cfg.EnableEpochs.SCProcessorV2EnableEpoch
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	schedule, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: cfg.GasSchedule, ConfigDir: "../../../cmd/node/config/gasSchedules",
		EpochNotifier: forking.NewGenericEpochNotifier(), WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	accountsDir := t.TempDir()
	openContext := func() (*vm.VMTestContext, storage.Storer) {
		t.Helper()
		db := testdb.CreateStorer(accountsDir)
		require.NotNil(t, db)
		c, err := vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorDBAndGasAndRoundConfig(
			cfg.EnableEpochs, coord, db, schedule, testscommon.GetDefaultRoundsConfig(), 1)
		require.NoError(t, err)
		setNewEpochOnContext(c, epoch)
		return c, db
	}
	c, db := openContext()
	closeContext := func() {
		c.Close()
		require.NoError(t, c.Accounts.Close())
		require.NoError(t, db.Close())
	}
	t.Cleanup(func() {
		if c != nil {
			closeContext()
		}
	})
	owner := []byte("12345678901234567890123456789010")
	token := []byte("ORDINARY-abcdef")
	const starting = int64(100000000)
	utils.CreateAccountWithESDTBalanceAndRoles(t, c.Accounts, owner, big.NewInt(starting), token, 0, big.NewInt(100),
		[][]byte{[]byte(core.ESDTRoleLocalBurn)})
	preRoot, err := c.Accounts.Commit()
	require.NoError(t, err)
	c.CreateBlockStarted()
	const price, headroom, intrinsic = uint64(10), uint64(10000), uint64(50000)
	require.Equal(t, intrinsic, c.GasSchedule.LatestGasSchedule()[common.BuiltInCost][core.BuiltInFunctionESDTLocalBurn])
	tx := utils.CreateESDTLocalBurnTx(0, owner, owner, token, big.NewInt(40), price, 0)
	tx.ChainID, tx.Version = integrationTests.ChainID, core.InitialVersionOfTransaction
	wantData := "ESDTLocalBurn@" + hex.EncodeToString(token) + "@28"
	require.Equal(t, []byte(wantData), tx.Data)
	base := uint64(1 + len(wantData))
	tx.GasLimit = base + intrinsic + headroom
	require.Equal(t, base, c.EconomicsData.ComputeGasLimit(tx))
	expectedFee := big.NewInt(int64((base + intrinsic) * price))
	expectedRefund := big.NewInt(int64(headroom * price))
	txRaw, err := c.Marshalizer.Marshal(tx)
	require.NoError(t, err)
	original := testdb.TestHasher.Compute(string(txRaw))
	code, err := c.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, expectedFee, c.TxFeeHandler.GetAccumulatedFees())
	results := c.GetIntermediateTransactions(t)
	require.Len(t, results, 1)
	scr, ok := results[0].(*smartContractResult.SmartContractResult)
	require.True(t, ok)
	require.Equal(t, original, scr.OriginalTxHash)
	require.Equal(t, original, scr.PrevTxHash)
	require.Equal(t, owner, scr.SndAddr)
	require.Equal(t, owner, scr.RcvAddr)
	require.Equal(t, expectedRefund, scr.Value)
	require.Zero(t, scr.GasLimit)
	require.Equal(t, price, scr.GasPrice)
	require.Equal(t, uint64(1), scr.Nonce)
	require.Equal(t, new(big.Int).SetUint64(tx.GasLimit*price), new(big.Int).Add(expectedFee, expectedRefund))

	checkAccount := func() {
		t.Helper()
		got, err := c.Accounts.LoadAccount(owner)
		require.NoError(t, err)
		user := got.(state.UserAccountHandler)
		require.Equal(t, new(big.Int).Sub(big.NewInt(starting), expectedFee), user.GetBalance())
		require.Equal(t, uint64(1), user.GetNonce())
		utils.CheckESDTBalance(t, c, owner, token, big.NewInt(60))
	}
	checkAccount()
	postRoot, err := c.Accounts.Commit()
	require.NoError(t, err)
	require.NotEqual(t, preRoot, postRoot)
	require.Zero(t, c.Accounts.JournalLen())
	raw, err := c.Marshalizer.Marshal(scr)
	require.NoError(t, err)
	resultHash := testdb.TestHasher.Compute(string(raw))
	dir := t.TempDir()
	openStorage := func() *dataRetriever.ChainStorer {
		t.Helper()
		epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
		unit := dataRetriever.UnsignedTransactionUnit
		s, err := pruning.NewPruningStorer(pruning.StorerArgs{
			PruningEnabled: true, Identifier: unit.String(), ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 2),
			PathManager:      &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, e uint32, u string) string { return filepath.Join(dir, u, fmt.Sprint(e)) }},
			CacheConf:        storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
			PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) { return database.NewLevelDB(path, 1, 1, 10, 0) }},
			Notifier:         &storageMock.EpochStartNotifierStub{}, EpochsData: epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
			OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return true }},
			CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return true }},
			MaxBatchSize:           1, StateStatsHandler: disabled.NewStateStatistics(),
		})
		require.NoError(t, err)
		service := dataRetriever.NewChainStorer()
		service.AddStorer(unit, s)
		return service
	}
	service := openStorage()
	t.Cleanup(func() {
		if service != nil {
			require.NoError(t, service.CloseAll())
		}
	})
	newWriter := func() interface {
		AddIntermediateTransactions([]data.TransactionHandler, []byte) error
		SaveCurrentIntermediateTxToStorage()
		CreateMarshalledData([][]byte) ([][]byte, error)
		GetAllCurrentFinishedTxs() map[string]data.TransactionHandler
	} {
		t.Helper()
		w, err := postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
			Hasher: testdb.TestHasher, Marshalizer: c.Marshalizer, Coordinator: coord, PubkeyConv: vm.TestAddressPubkeyConverter,
			Store: service, BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
			EconomicsFee: c.EconomicsData, EnableEpochsHandler: c.EnableEpochsHandler, TxExecutionOrderHandler: ordering.NewOrderedCollection(),
		})
		require.NoError(t, err)
		return w
	}
	writer := newWriter()
	require.Empty(t, writer.GetAllCurrentFinishedTxs())
	require.NoError(t, writer.AddIntermediateTransactions(results, original))
	require.Equal(t, map[string]data.TransactionHandler{string(resultHash): scr}, writer.GetAllCurrentFinishedTxs())
	payload, err := writer.CreateMarshalledData([][]byte{resultHash})
	require.NoError(t, err)
	require.Equal(t, [][]byte{raw}, payload)
	writer.SaveCurrentIntermediateTxToStorage()
	read := func() {
		t.Helper()
		s, err := service.GetStorer(dataRetriever.UnsignedTransactionUnit)
		require.NoError(t, err)
		got, err := s.GetFromEpoch(resultHash, epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		decoded := &smartContractResult.SmartContractResult{}
		require.NoError(t, c.Marshalizer.Unmarshal(decoded, got))
		// Protobuf normalizes empty byte slices to nil on decode. Compare
		// the complete canonical wire rather than Go slice representation.
		reencoded, err := c.Marshalizer.Marshal(decoded)
		require.NoError(t, err)
		require.Equal(t, raw, reencoded)
		require.Equal(t, original, decoded.OriginalTxHash)
		require.Equal(t, original, decoded.PrevTxHash)
		require.Equal(t, expectedRefund, decoded.Value)
		root, err := c.Accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, postRoot, root)
		require.Zero(t, c.Accounts.JournalLen())
	}
	read()
	require.NoError(t, service.CloseAll())
	service = nil
	closeContext()
	c = nil
	c, db = openContext()
	require.NoError(t, c.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(postRoot)))
	checkAccount()
	service = openStorage()
	writer = newWriter()
	require.Empty(t, writer.GetAllCurrentFinishedTxs(), "cold owner does not manufacture current work")
	read()
	observation, err := json.Marshal(struct {
		Transaction, Original, Result, ResultHash, PreRoot, PostRoot []byte
		Fee, Refund                                                  string
	}{
		txRaw, original, raw, resultHash, preRoot, postRoot, expectedFee.String(), expectedRefund.String(),
	})
	require.NoError(t, err)
	t.Logf("PARTC_ORDINARY=%x", observation)
}
