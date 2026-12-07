package process

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/outport/process/transactionsfee"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// The existing local report provider consumes the actual stock fee owner and
// reads its ordinary original from a reopened native archive. The coordinator
// supplies detached display records only; no block or transaction is executed.
func TestQualF6OrdinaryNativeFeeReportConsumer(t *testing.T) {
	root := filepath.Join("..", "..", "cmd", "node", "config")
	feeConfig, err := common.LoadEconomicsConfig(filepath.Join(root, "economics.toml"))
	require.NoError(t, err)
	epochConfig, err := common.LoadEpochConfig(filepath.Join(root, "enableEpochs.toml"))
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochConfig.EnableEpochs, epochs)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: feeConfig, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(1),
		PubkeyConverter: converter, ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	epochs.CheckEpoch(&block.Header{Epoch: 0})
	require.False(t, flags.IsFlagEnabledInEpoch(common.AndromedaFlag, 0))
	require.False(t, flags.IsFlagEnabledInEpoch(common.GasPriceModifierFlag, 0))

	path := t.TempDir()
	openArchive := func() *storageunit.Unit {
		t.Helper()
		cache, e := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, e)
		db, e := database.NewLevelDB(path, 1, 10, 4, 0)
		require.NoError(t, e)
		unit, e := storageunit.NewStorageUnit(cache, db)
		if e != nil {
			_ = db.Close()
		}
		require.NoError(t, e)
		return unit
	}
	marshaller := &marshal.GogoProtoMarshalizer{}
	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, coordinator.SelfId(), coordinator.ComputeId(sender))
	const price = uint64(1000000000)
	archived := &transaction.Transaction{
		SndAddr: sender, RcvAddr: receiver, Nonce: 1, Data: []byte("note"),
		Value: big.NewInt(0), GasPrice: price, GasLimit: 80000,
	}
	raw, err := marshaller.Marshal(archived)
	require.NoError(t, err)
	archiveKey := []byte("ordinary retained original")
	func() {
		writer := openArchive()
		defer func() { require.NoError(t, writer.Close()) }()
		require.NoError(t, writer.Put(archiveKey, raw))
	}()
	archive := openArchive()
	defer func() { require.NoError(t, archive.Close()) }()

	processor, err := transactionsfee.NewTransactionsFeeProcessor(transactionsfee.ArgTransactionsFeeProcessor{
		Marshaller: marshaller, TransactionsStorer: archive, ShardCoordinator: coordinator,
		TxFeeCalculator: owner, PubKeyConverter: converter, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags,
	})
	require.NoError(t, err)

	plain := &transaction.Transaction{
		SndAddr: sender, RcvAddr: receiver, Nonce: 2, Data: []byte("memo"),
		Value: big.NewInt(0), GasPrice: price, GasLimit: 80000,
	}
	detachedDisplay := func(original []byte) *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{
			OriginalTxHash: bytes.Clone(original), PrevTxHash: []byte("previous ordinary display"),
			RcvAddr: bytes.Clone(sender), Data: []byte("@ok"), Value: big.NewInt(6000000000000),
		}
	}
	available := detachedDisplay(archiveKey)
	absent := detachedDisplay([]byte("unavailable ordinary original"))
	plainKey, availableKey, absentKey := "ordinary plain row", "ordinary archive view", "ordinary unavailable view"
	// Snapshot detached native source bytes, not their output wrapper.
	sourceBytes := func(value any) []byte {
		t.Helper()
		encoded, marshalErr := marshaller.Marshal(value)
		require.NoError(t, marshalErr)
		return encoded
	}
	plainBefore := sourceBytes(plain)
	availableBefore, absentBefore := sourceBytes(available), sourceBytes(absent)
	assertUnannotated := func(info *outportcore.FeeInfo) {
		t.Helper()
		require.NotNil(t, info)
		require.Equal(t, uint64(0), info.GetGasUsed())
		require.Equal(t, big.NewInt(0), info.Fee)
		require.Equal(t, big.NewInt(0), info.InitialPaidFee)
		require.False(t, info.HadRefund)
	}

	// Only unrelated block/report collaborators remain ordinary test seams.
	// The fee annotation, archive, wrapper and consumer are real.
	args := createArgOutportDataProvider()
	args.ShardCoordinator = coordinator
	args.EnableEpochsHandler = flags
	args.Marshaller = marshaller
	args.TransactionsFeeProcessor = processor
	args.EconomicsData = owner
	args.NodesCoordinator = &shardingMocks.NodesCoordinatorMock{
		GetValidatorsPublicKeysCalled: func([]byte, uint64, uint32, uint32) (string, []string, error) {
			return "", nil, nil
		},
		GetValidatorsIndexesCalled: func([]string, uint32) ([]uint64, error) {
			return []uint64{}, nil
		},
	}
	args.TxCoordinator = &testscommon.TransactionCoordinatorMock{
		GetAllCurrentUsedTxsCalled: func(kind block.Type) map[string]data.TransactionHandler {
			switch kind {
			case block.TxBlock:
				return map[string]data.TransactionHandler{plainKey: plain}
			case block.SmartContractResultBlock:
				return map[string]data.TransactionHandler{availableKey: available, absentKey: absent}
			default:
				return nil
			}
		},
	}
	provider, err := NewOutportDataProvider(args)
	require.NoError(t, err)

	report, err := provider.PrepareOutportSaveBlockData(ArgPrepareOutportSaveBlockData{
		Header: &block.Header{Epoch: 0}, Body: &block.Body{}, HeaderHash: []byte("ordinary detached report"),
	})
	require.NoError(t, err)
	pool := report.OutportBlock.TransactionPool
	require.Len(t, pool.Transactions, 1)
	require.Len(t, pool.SmartContractResults, 2)

	// Independently calculated from the stock historical price and minimum
	// plus per-data-byte units; these are display amounts, not consumed gas.
	plainInfo := pool.Transactions[hex.EncodeToString([]byte(plainKey))]
	require.NotNil(t, plainInfo)
	require.Equal(t, plain, plainInfo.Transaction)
	require.Equal(t, uint64(56000), plainInfo.FeeInfo.GetGasUsed())
	require.Equal(t, "56000000000000", plainInfo.FeeInfo.GetFee().String())
	require.Equal(t, "80000000000000", plainInfo.FeeInfo.GetInitialPaidFee().String())

	availableInfo := pool.SmartContractResults[hex.EncodeToString([]byte(availableKey))]
	absentInfo := pool.SmartContractResults[hex.EncodeToString([]byte(absentKey))]
	require.NotNil(t, availableInfo)
	require.NotNil(t, absentInfo)
	require.Equal(t, available, availableInfo.SmartContractResult)
	require.Equal(t, absent, absentInfo.SmartContractResult)
	require.Equal(t, uint64(74000), availableInfo.FeeInfo.GetGasUsed())
	require.Equal(t, "74000000000000", availableInfo.FeeInfo.GetFee().String())
	assertUnannotated(absentInfo.FeeInfo)
	require.NotSame(t, availableInfo.FeeInfo, absentInfo.FeeInfo)

	// The real report DTO retains exact ordinary fee values on its JSON view.
	wire, err := json.Marshal(availableInfo.FeeInfo)
	require.NoError(t, err)
	var decoded outportcore.FeeInfo
	require.NoError(t, json.Unmarshal(wire, &decoded))
	require.Equal(t, availableInfo.FeeInfo.GetGasUsed(), decoded.GetGasUsed())
	require.Equal(t, availableInfo.FeeInfo.GetFee(), decoded.GetFee())
	require.Equal(t, big.NewInt(6000000000000), available.Value)
	require.Equal(t, big.NewInt(6000000000000), absent.Value)
	stillStored, err := archive.Get(archiveKey)
	require.NoError(t, err)
	require.Equal(t, raw, stillStored)
	t.Logf("ordinary archive report consumer: plain units=%d fee=%s initial=%s; archive units=%d fee=%s; unavailable left unannotated",
		plainInfo.FeeInfo.GetGasUsed(), plainInfo.FeeInfo.GetFee(), plainInfo.FeeInfo.GetInitialPaidFee(),
		availableInfo.FeeInfo.GetGasUsed(), availableInfo.FeeInfo.GetFee())

	// At the stock later epoch, the provider reports separately retained
	// deferred result data. This only calls its local read/DTO assembly,
	// not any executor, consensus/proof collector or publication path.
	epochs.CheckEpoch(&block.Header{Epoch: 2})
	require.True(t, flags.IsFlagEnabledInEpoch(common.GasPriceModifierFlag, 2))
	require.True(t, flags.IsFlagEnabledInEpoch(common.SupernovaFlag, 2))
	currentAvailable := detachedDisplay(archiveKey)
	currentAvailable.Value = big.NewInt(60000000000)
	currentAbsent := detachedDisplay([]byte("unavailable ordinary original"))
	currentAbsent.Value = big.NewInt(60000000000)
	currentAvailableBefore, currentAbsentBefore := sourceBytes(currentAvailable), sourceBytes(currentAbsent)

	pools := dataRetriever.NewPoolsHolderMock()
	defer func() { require.NoError(t, pools.Close()) }()
	deferredKey := []byte("detached deferred report")
	pools.ExecutedMiniBlocks().Put(deferredKey, []*block.MiniBlock{}, 0)
	post := pools.PostProcessTransactions()
	post.Put(deferredKey, map[block.Type]map[string]data.TransactionHandler{
		block.TxBlock:                  {plainKey: plain},
		block.SmartContractResultBlock: {availableKey: currentAvailable, absentKey: currentAbsent},
	}, 1)
	post.Put(common.PrepareLogEventsKey(deferredKey), []data.LogDataHandler{}, 0)
	post.Put(common.PrepareUnexecutableTxHashesKey(deferredKey), [][]byte{}, 0)
	ordered := [][]byte{[]byte(plainKey), []byte(availableKey), []byte(absentKey)}
	post.Put(common.PrepareOrderedTxHashesKey(deferredKey), ordered, 1)
	// Required detached cached report metadata, deliberately not a measured
	// header gas consumption or authoritative execution observation.
	headerGas := &outportcore.HeaderGasConsumption{}
	post.Put(common.PrepareHeaderGasDataKey(deferredKey), headerGas, 0)
	args.DataPool = pools
	currentProvider, err := NewOutportDataProvider(args)
	require.NoError(t, err)

	deferred, err := currentProvider.prepareExecutionResultsData(ArgPrepareOutportSaveBlockData{
		Header: &block.HeaderV3{
			ExecutionResults: []*block.ExecutionResult{{
				BaseExecutionResult: &block.BaseExecutionResult{
					HeaderHash: deferredKey, HeaderNonce: 3, HeaderEpoch: 2,
				},
			}},
		},
	})
	require.NoError(t, err)
	require.Len(t, deferred, 1)
	deferredReport := deferred[hex.EncodeToString(deferredKey)]
	require.NotNil(t, deferredReport)
	require.Equal(t, uint64(3), deferredReport.HeaderNonce)
	require.Equal(t, headerGas, deferredReport.HeaderGasConsumption)
	deferredPool := deferredReport.TransactionPool
	require.Len(t, deferredPool.Transactions, 1)
	require.Len(t, deferredPool.SmartContractResults, 2)

	currentPlainInfo := deferredPool.Transactions[hex.EncodeToString([]byte(plainKey))]
	currentAvailableInfo := deferredPool.SmartContractResults[hex.EncodeToString([]byte(availableKey))]
	currentAbsentInfo := deferredPool.SmartContractResults[hex.EncodeToString([]byte(absentKey))]
	require.NotNil(t, currentPlainInfo)
	require.NotNil(t, currentAvailableInfo)
	require.NotNil(t, currentAbsentInfo)
	require.Equal(t, uint64(56000), currentPlainInfo.FeeInfo.GetGasUsed())
	require.Equal(t, "56000000000000", currentPlainInfo.FeeInfo.GetFee().String())
	require.Equal(t, "56240000000000", currentPlainInfo.FeeInfo.GetInitialPaidFee().String())
	require.Equal(t, uint64(74000), currentAvailableInfo.FeeInfo.GetGasUsed())
	require.Equal(t, "56180000000000", currentAvailableInfo.FeeInfo.GetFee().String())
	assertUnannotated(currentAbsentInfo.FeeInfo)
	require.Equal(t, uint32(0), currentPlainInfo.GetExecutionOrder())
	require.Equal(t, uint32(1), currentAvailableInfo.GetExecutionOrder())
	require.Equal(t, uint32(2), currentAbsentInfo.GetExecutionOrder())
	require.Equal(t, "80000000000000", plainInfo.FeeInfo.GetInitialPaidFee().String())
	require.Equal(t, "74000000000000", availableInfo.FeeInfo.GetFee().String())
	require.NotSame(t, currentPlainInfo.FeeInfo, plainInfo.FeeInfo)
	require.NotSame(t, currentAvailableInfo.FeeInfo, availableInfo.FeeInfo)
	stillStored, err = archive.Get(archiveKey)
	require.NoError(t, err)
	require.Equal(t, raw, stillStored)
	require.Equal(t, big.NewInt(60000000000), currentAvailable.Value)
	require.Equal(t, big.NewInt(60000000000), currentAbsent.Value)
	require.Equal(t, plainBefore, sourceBytes(plain))
	require.Equal(t, availableBefore, sourceBytes(available))
	require.Equal(t, absentBefore, sourceBytes(absent))
	require.Equal(t, currentAvailableBefore, sourceBytes(currentAvailable))
	require.Equal(t, currentAbsentBefore, sourceBytes(currentAbsent))
	t.Logf("ordinary deferred report consumer: plain units=%d fee=%s initial=%s; archive units=%d fee=%s; unavailable left unannotated",
		currentPlainInfo.FeeInfo.GetGasUsed(), currentPlainInfo.FeeInfo.GetFee(), currentPlainInfo.FeeInfo.GetInitialPaidFee(),
		currentAvailableInfo.FeeInfo.GetGasUsed(), currentAvailableInfo.FeeInfo.GetFee())
}
