package transactionsfee

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/stretchr/testify/require"
)

// The ordinary historical report accepts already-decoded legacy display
// metadata, as in TestQualSP218OrdinaryHistoricalFeeObservation. The
// outer row contains only a report label, not a legacy call or signature.
// The stock epoch, economics owner and native archive read are real.
func TestQualF6OrdinaryHistoricalArchiveDisplay(t *testing.T) {
	root := filepath.Join("..", "..", "..", "cmd", "node", "config")
	config, err := common.LoadEconomicsConfig(filepath.Join(root, "economics.toml"))
	require.NoError(t, err)
	epochConfig, err := common.LoadEpochConfig(filepath.Join(root, "enableEpochs.toml"))
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochConfig.EnableEpochs, epochs)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: config, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(1), PubkeyConverter: pubKeyConverter,
		ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	epochs.CheckEpoch(&block.Header{Epoch: 0})
	require.False(t, flags.IsFlagEnabledInEpoch(common.RelayedTransactionsV1V2DisableFlag, 0))
	require.False(t, flags.IsFlagEnabledInEpoch(common.FixRelayedBaseCostFlag, 0))
	require.True(t, flags.IsFlagEnabledInEpoch(common.RelayedTransactionsV1V2DisableFlag, 1))
	require.True(t, flags.IsFlagEnabledInEpoch(common.FixRelayedBaseCostFlag, 1))

	cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
	require.NoError(t, err)
	persist, err := database.NewLevelDB(t.TempDir(), 1, 10, 4, 0)
	require.NoError(t, err)
	archive, err := storageunit.NewStorageUnit(cache, persist)
	if err != nil {
		_ = persist.Close()
	}
	require.NoError(t, err)
	defer func() { require.NoError(t, archive.Close()) }()
	marshaller := &marshal.GogoProtoMarshalizer{}
	sender := bytes.Repeat([]byte{0x22}, 32)
	receiver := bytes.Repeat([]byte{0x44}, 32)
	label := []byte("historical fee row")
	const price = uint64(1000000000)
	const innerGas = uint64(80000)
	outerIntrinsic := uint64(50000 + 1500*len(label))
	outer := &transaction.Transaction{
		SndAddr: sender, RcvAddr: receiver, Data: label,
		Value: big.NewInt(0), GasLimit: outerIntrinsic + innerGas, GasPrice: price,
	}
	inner := &transaction.Transaction{
		SndAddr: receiver, RcvAddr: sender, Data: []byte("memo"),
		Value: big.NewInt(0), GasLimit: innerGas, GasPrice: price,
	}
	raw, err := marshaller.Marshal(outer)
	require.NoError(t, err)
	innerMetadata, err := marshaller.Marshal(inner)
	require.NoError(t, err)
	key := []byte("historical display row")
	require.NoError(t, archive.Put(key, raw))

	// Only the report's existing decoded metadata seam is supplied; the
	// inert label traverses actual native storage and fee ownership.
	args := ArgTransactionsFeeProcessor{
		Marshaller: marshaller, TransactionsStorer: archive, ShardCoordinator: coordinator,
		TxFeeCalculator: owner, PubKeyConverter: pubKeyConverter, EnableEpochsHandler: flags,
		ArgsParser: &testscommon.ArgumentParserMock{ParseCallDataCalled: func(data string) (string, [][]byte, error) {
			require.Equal(t, string(label), data)
			return core.RelayedTransaction, [][]byte{innerMetadata}, nil
		}},
	}
	p, err := NewTransactionsFeeProcessor(args)
	require.NoError(t, err)
	retained, err := p.txGetter.GetTxByHash(key)
	require.NoError(t, err)
	require.Equal(t, outer, retained)
	const nominalRefundUnits = uint64(10000)
	nominalRefund := new(big.Int).SetUint64(nominalRefundUnits * price)
	report := &outportcore.SCRInfo{
		SmartContractResult: &smartContractResult.SmartContractResult{
			OriginalTxHash: key, PrevTxHash: []byte("earlier display row"),
			RcvAddr: sender, Data: []byte("@ok"), Value: nominalRefund,
		},
		FeeInfo: &outportcore.FeeInfo{},
	}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		SmartContractResults: map[string]*outportcore.SCRInfo{"historical display only": report},
	}, 0))
	wantGas := outerIntrinsic + innerGas - nominalRefundUnits
	require.Equal(t, wantGas, report.FeeInfo.GetGasUsed())
	require.Equal(t, new(big.Int).SetUint64(wantGas*price), report.FeeInfo.GetFee())
	require.Equal(t, new(big.Int).SetUint64(nominalRefundUnits*price), nominalRefund)

	// A separate ordinary nonlegacy label is read by the actual parser at the
	// same historical epoch, not treated as an old display wrapper.
	args.ArgsParser = smartContract.NewArgumentParser()
	ordinary, err := NewTransactionsFeeProcessor(args)
	require.NoError(t, err)
	require.Nil(t, ordinary.getUserTxOfRelayed(inner, 0))
	stillStored, err := archive.Get(key)
	require.NoError(t, err)
	require.Equal(t, raw, stillStored)
	t.Logf("ordinary historical archive display epoch=0 gas=%d fee=%s", report.FeeInfo.GetGasUsed(), report.FeeInfo.GetFee())
}
