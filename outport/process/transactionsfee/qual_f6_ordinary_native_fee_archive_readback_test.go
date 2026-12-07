package transactionsfee

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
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
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// Read the ordinary outport reporting view from a disposable archive and the
// actual stock native economics source. All rows are detached display
// fixtures; none is a signed or executed original or canonical result.
func TestQualF6OrdinaryNativeFeeArchiveReadback(t *testing.T) {
	configRoot := filepath.Join("..", "..", "..", "cmd", "node", "config")
	fees, err := common.LoadEconomicsConfig(filepath.Join(configRoot, "economics.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(configRoot, "enableEpochs.toml"))
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochs)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	feeOwner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: fees, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(1), PubkeyConverter: pubKeyConverter,
		ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	epochs.CheckEpoch(&block.Header{Epoch: 1})

	path := t.TempDir()
	open := func() *storageunit.Unit {
		t.Helper()
		cache, e := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, e)
		persist, e := database.NewLevelDB(path, 1, 10, 4, 0)
		require.NoError(t, e)
		unit, e := storageunit.NewStorageUnit(cache, persist)
		if e != nil {
			_ = persist.Close()
		}
		require.NoError(t, e)
		return unit
	}
	marshaller := &marshal.GogoProtoMarshalizer{}
	sender := bytes.Repeat([]byte{0x22}, 32)
	receiver := bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, coordinator.SelfId(), coordinator.ComputeId(sender))
	// The same public ordinary data shape qualified in the stock source
	// fee test; no original signature, chain admission or result production.
	original := &transaction.Transaction{
		SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), Nonce: 4,
		GasPrice: 1000000000, GasLimit: 313000,
		Data: []byte("ESDTTransfer@53414d504c452d616263646566@07"),
	}
	raw, err := marshaller.Marshal(original)
	require.NoError(t, err)
	key := []byte("ordinary archive row")
	func() {
		writer := open()
		defer func() { require.NoError(t, writer.Close()) }()
		require.NoError(t, writer.Put(key, raw))
	}()
	archive := open()
	defer func() { require.NoError(t, archive.Close()) }()
	p, err := NewTransactionsFeeProcessor(ArgTransactionsFeeProcessor{
		Marshaller: marshaller, TransactionsStorer: archive, ShardCoordinator: coordinator,
		TxFeeCalculator: feeOwner, PubKeyConverter: pubKeyConverter,
		ArgsParser: smartContract.NewArgumentParser(), EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	stored, err := p.txGetter.GetTxByHash(key)
	require.NoError(t, err)
	require.Equal(t, original, stored)

	plain := &outportcore.TxInfo{Transaction: stored, FeeInfo: &outportcore.FeeInfo{}}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		Transactions: map[string]*outportcore.TxInfo{hex.EncodeToString(key): plain},
	}, 1))
	require.Equal(t, uint64(113000), plain.FeeInfo.GetGasUsed())
	require.Equal(t, "113000000000000", plain.FeeInfo.GetFee().String())
	require.Equal(t, "115000000000000", plain.FeeInfo.GetInitialPaidFee().String())

	// Result-only archive reporting can find the ordinary original in a
	// separate storage unit. A missing archival row remains unannotated.
	// These two display records are not admitted, published or executed SCRs.
	display := func(row []byte) *outportcore.SCRInfo {
		return &outportcore.SCRInfo{
			SmartContractResult: &smartContractResult.SmartContractResult{
				OriginalTxHash: row, PrevTxHash: []byte("earlier archive row"),
				RcvAddr: sender, Data: []byte("@6f6b"), Value: big.NewInt(500000000000),
			},
			FeeInfo: &outportcore.FeeInfo{},
		}
	}
	available := display(key)
	unavailable := display([]byte("unavailable archive row"))
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		SmartContractResults: map[string]*outportcore.SCRInfo{"available": available, "unavailable": unavailable},
	}, 1))
	require.Equal(t, uint64(263000), available.FeeInfo.GetGasUsed())
	require.Equal(t, "114500000000000", available.FeeInfo.GetFee().String())
	require.Equal(t, &outportcore.FeeInfo{}, unavailable.FeeInfo)
	encoded, err := json.Marshal(available.FeeInfo)
	require.NoError(t, err)
	var decoded outportcore.FeeInfo
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	require.Equal(t, available.FeeInfo.GetGasUsed(), decoded.GetGasUsed())
	require.Equal(t, available.FeeInfo.GetFee(), decoded.GetFee())
	require.Equal(t, big.NewInt(500000000000), available.SmartContractResult.Value)
	require.Equal(t, big.NewInt(500000000000), unavailable.SmartContractResult.Value)

	// The same nominal ordinary fee report can also read the original and
	// its detached result in one view instead of joining through storage.
	// Both report branches must display identical gas and fee amounts.
	matched := display(key)
	matched.SmartContractResult.PrevTxHash = bytes.Clone(key)
	matched.SmartContractResult.Nonce = stored.Nonce + 1
	paired := &outportcore.TxInfo{Transaction: stored, FeeInfo: &outportcore.FeeInfo{}}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		Transactions:         map[string]*outportcore.TxInfo{hex.EncodeToString(key): paired},
		SmartContractResults: map[string]*outportcore.SCRInfo{"paired display": matched},
	}, 1))
	require.Equal(t, available.FeeInfo.GetGasUsed(), paired.FeeInfo.GetGasUsed())
	require.Equal(t, available.FeeInfo.GetFee(), paired.FeeInfo.GetFee())
	require.Equal(t, plain.FeeInfo.GetInitialPaidFee(), paired.FeeInfo.GetInitialPaidFee())
	require.True(t, paired.FeeInfo.HadRefund)

	// Ordinary native reporting also accepts a preclassified report row
	// and a result log label without executing or reclassifying either.
	invalid := &outportcore.TxInfo{Transaction: stored, FeeInfo: &outportcore.FeeInfo{}}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		InvalidTxs: map[string]*outportcore.TxInfo{"preclassified display": invalid},
	}, 1))
	require.Equal(t, stored.GasLimit, invalid.FeeInfo.GetGasUsed())
	require.Equal(t, plain.FeeInfo.GetInitialPaidFee(), invalid.FeeInfo.GetFee())
	require.Equal(t, invalid.FeeInfo.GetFee(), invalid.FeeInfo.GetInitialPaidFee())

	for _, identifier := range []string{core.WriteLogIdentifier, core.SignalErrorOperation} {
		logged := &outportcore.TxInfo{Transaction: stored, FeeInfo: &outportcore.FeeInfo{}}
		require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
			Transactions: map[string]*outportcore.TxInfo{hex.EncodeToString(key): logged},
			Logs:         []*transaction.LogData{{TxHash: hex.EncodeToString(key), Log: &transaction.Log{Events: []*transaction.Event{{Identifier: []byte(identifier)}}}}},
		}, 1))
		require.Equal(t, stored.GasLimit, logged.FeeInfo.GetGasUsed())
		require.Equal(t, plain.FeeInfo.GetInitialPaidFee(), logged.FeeInfo.GetFee())
		require.Equal(t, plain.FeeInfo.GetInitialPaidFee(), logged.FeeInfo.GetInitialPaidFee())
	}

	// Ordinary records unrelated to the local original's fee display do not
	// acquire annotations. These are detached reporting records only.
	nonFee := display(key)
	nonFee.SmartContractResult.Value = big.NewInt(0)
	otherShard := display(key)
	otherShard.SmartContractResult.RcvAddr = bytes.Repeat([]byte{0x33}, 32)
	require.NotEqual(t, coordinator.SelfId(), coordinator.ComputeId(otherShard.SmartContractResult.RcvAddr))
	otherAccount := display(key)
	otherAccount.SmartContractResult.RcvAddr = bytes.Repeat([]byte{0x66}, 32)
	require.Equal(t, coordinator.SelfId(), coordinator.ComputeId(otherAccount.SmartContractResult.RcvAddr))
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		SmartContractResults: map[string]*outportcore.SCRInfo{"no fee": nonFee, "other shard": otherShard, "other account": otherAccount},
	}, 1))
	for _, record := range []*outportcore.SCRInfo{nonFee, otherShard, otherAccount} {
		require.Equal(t, &outportcore.FeeInfo{}, record.FeeInfo)
	}

	ordinaryResult := display(key)
	ordinaryResult.SmartContractResult.Data = []byte("ordinary metadata")
	ordinaryResult.SmartContractResult.Value = big.NewInt(0)
	ordinary := &outportcore.TxInfo{Transaction: stored, FeeInfo: &outportcore.FeeInfo{}}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{
		Transactions:         map[string]*outportcore.TxInfo{hex.EncodeToString(key): ordinary},
		SmartContractResults: map[string]*outportcore.SCRInfo{"metadata only": ordinaryResult},
	}, 1))
	require.Equal(t, plain.FeeInfo, ordinary.FeeInfo)
	require.Equal(t, &outportcore.FeeInfo{}, ordinaryResult.FeeInfo)
	nativeMove := &transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(1), GasLimit: 50000, GasPrice: 1000000000}
	require.Nil(t, p.getUserTxOfRelayed(nativeMove, 1))
	move := &outportcore.TxInfo{Transaction: nativeMove, FeeInfo: &outportcore.FeeInfo{}}
	require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{Transactions: map[string]*outportcore.TxInfo{"ordinary move": move}}, 1))
	require.Equal(t, uint64(50000), move.FeeInfo.GetGasUsed())
	require.Equal(t, "50000000000000", move.FeeInfo.GetFee().String())

	// The existing ordinary report parser's resolved self-call metadata
	// is a display input, not an executable NFT payload. The absent
	// destination and resolved ordinary contract destination have distinct
	// report classifications. The real fee owner provides each amount.
	savedParser := p.dataFieldParser
	contractAddress := make([]byte, 32)
	contractAddress[31] = 0x22
	require.True(t, core.IsSmartContractAddress(contractAddress))
	for _, tc := range []struct {
		name      string
		addresses [][]byte
		full      bool
	}{
		{"destination unavailable", nil, false},
		{"destination resolved", [][]byte{contractAddress}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label := []byte("ordinary NFT display")
			p.dataFieldParser = &testscommon.DataFieldParserStub{ParseCalled: func(data, from, to []byte, _, _ uint32) *datafield.ResponseParseData {
				require.Equal(t, label, data)
				require.Equal(t, sender, from)
				require.Equal(t, sender, to)
				return &datafield.ResponseParseData{Operation: core.BuiltInFunctionESDTNFTTransfer, Function: "receive", Receivers: tc.addresses}
			}}
			dto := &transaction.Transaction{SndAddr: sender, RcvAddr: sender, Data: label, Value: big.NewInt(0), GasLimit: 313000, GasPrice: 1000000000}
			info := &outportcore.TxInfo{Transaction: dto, FeeInfo: &outportcore.FeeInfo{}}
			require.NoError(t, p.PutFeeAndGasUsed(&outportcore.TransactionPool{Transactions: map[string]*outportcore.TxInfo{"display": info}}, 1))
			wantGas := feeOwner.ComputeGasLimit(dto)
			if tc.full {
				wantGas = dto.GasLimit
			}
			require.Equal(t, wantGas, info.FeeInfo.GetGasUsed())
			require.Equal(t, feeOwner.ComputeTxFeeBasedOnGasUsed(dto, wantGas), info.FeeInfo.GetFee())
			require.Equal(t, feeOwner.ComputeTxFee(dto), info.FeeInfo.GetInitialPaidFee())
		})
	}
	p.dataFieldParser = savedParser

	got := make(map[string][]byte)
	archive.RangeKeys(func(k, v []byte) bool {
		got[string(k)] = bytes.Clone(v)
		return true
	})
	require.Equal(t, map[string][]byte{string(key): raw}, got)
	t.Logf("ordinary archive display gas=%d initial=%s result_display_gas=%d result_display_fee=%s stored_rows=%d",
		plain.FeeInfo.GetGasUsed(), plain.FeeInfo.GetInitialPaidFee(), available.FeeInfo.GetGasUsed(), available.FeeInfo.GetFee(), len(got))
}
