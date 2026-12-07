package smartContract

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the exact shipped native ordinary gas schedule and economics source
// for positive arithmetic on detached report records. None of the VMOutput,
// transaction, or SCR values is an actual produced or admitted result. No
// VM, processor, account, fee collector, journal or publisher is invoked.
func TestQualF6OrdinaryNativeSmartContractFeeReport(t *testing.T) {
	root := filepath.Join("..", "..", "cmd", "node", "config")
	fees, err := common.LoadEconomicsConfig(filepath.Join(root, "economics.toml"))
	require.NoError(t, err)
	epochCfg, err := common.LoadEpochConfig(filepath.Join(root, "enableEpochs.toml"))
	require.NoError(t, err)
	require.Len(t, epochCfg.GasSchedule.GasScheduleByEpochs, 1)
	schedule, err := common.LoadGasScheduleConfig(filepath.Join(root, "gasSchedules", epochCfg.GasSchedule.GasScheduleByEpochs[0].FileName))
	require.NoError(t, err)
	const fn = core.BuiltInFunctionESDTTransfer
	configured := schedule[common.BuiltInCost][fn]
	require.Equal(t, uint64(200000), configured)

	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochs)
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: fees, ChainParamsHandler: &chainParameters.ChainParametersHolderMock{},
		EpochNotifier: epochs, EnableEpochsHandler: flags,
		TxVersionChecker: versioning.NewTxVersionChecker(1), PubkeyConverter: converter,
		ShardCoordinator: coord,
	})
	require.NoError(t, err)
	sc := &scProcessor{economicsFee: owner, enableEpochsHandler: flags, shardCoordinator: coord}
	sc.GasScheduleChange(schedule)
	require.Equal(t, configured, sc.builtInGasCosts[fn])
	require.Equal(t, schedule[common.BaseOperationCost]["StorePerByte"], sc.storePerByte)
	require.Equal(t, schedule[common.BaseOperationCost]["PersistPerByte"], sc.persistPerByte)

	local, remote := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)
	contract := make([]byte, 32)
	contract[8], contract[31] = 5, 0x44
	require.True(t, core.IsSmartContractAddress(contract))
	require.Equal(t, coord.SelfId(), coord.ComputeId(local))
	require.Equal(t, coord.SelfId(), coord.ComputeId(contract))
	require.NotEqual(t, coord.SelfId(), coord.ComputeId(remote))
	const price = uint64(1000000000)
	const provided, remaining = uint64(500000), uint64(80000)
	const forwarded, locked, remoteUsed = uint64(25000), uint64(5000), uint64(10000)
	payload := []byte("ESDTTransfer@53414d504c452d616263646566@07")
	intrinsic := uint64(50000 + 1500*len(payload))
	require.Equal(t, uint64(113000), intrinsic)
	// The stock legacy percentage takes the configured binary float rather
	// than the later exact decimal percentage. Use a rational reference for
	// these bounded whole-unit fixtures, independently of the native helper.
	// The one-unit legacy truncation is part of unchanged upstream behavior.
	rewardReference := func(gas, processingPrice uint64, modern bool) *big.Int {
		amount := new(big.Int).SetUint64(gas * processingPrice)
		if modern {
			return amount.Mul(amount, big.NewInt(3)).Div(amount, big.NewInt(10))
		}
		product := new(big.Rat).Mul(new(big.Rat).SetInt(amount), new(big.Rat).SetFloat64(0.3))
		return new(big.Int).Quo(product.Num(), product.Denom())
	}
	for _, setting := range fees.FeeSettings.GasLimitSettings {
		epoch := setting.EnableEpoch
		epochs.CheckEpoch(&block.Header{Epoch: epoch})
		require.Equal(t, 0.3, owner.DeveloperPercentage())
		require.True(t, flags.IsFlagEnabledInEpoch(common.SCDeployFlag, epoch))
		processPrice := price
		if epoch >= epochCfg.EnableEpochs.GasPriceModifierEnableEpoch {
			processPrice = 10000000
		}

		ordinaryGas, e := sc.computeBuiltInFuncGasUsed(process.MoveBalance, fn, provided, provided-configured, false)
		require.NoError(t, e)
		require.Equal(t, configured, ordinaryGas)
		localGas, e := sc.computeBuiltInFuncGasUsed(process.SCInvoking, fn, provided, remaining, false)
		require.NoError(t, e)
		require.Equal(t, configured, localGas)
		remoteGas, e := sc.computeBuiltInFuncGasUsed(process.SCInvoking, fn, provided, remaining, true)
		require.NoError(t, e)
		wantRemoteGas := configured
		if epoch >= epochCfg.EnableEpochs.ESDTMetadataContinuousCleanupEnableEpoch {
			wantRemoteGas = 0
		}
		require.Equal(t, wantRemoteGas, remoteGas)

		for _, row := range []struct {
			name        string
			sender      []byte
			builtin     uint64
			localSource bool
		}{
			{"local original display", local, localGas, true},
			{"remote original display", remote, remoteGas, false},
		} {
			tx := &transaction.Transaction{SndAddr: row.sender, RcvAddr: contract, Data: payload, Value: big.NewInt(0), GasLimit: provided, GasPrice: price}
			output := &vmcommon.VMOutput{
				GasRemaining: remaining,
				OutputAccounts: map[string]*vmcommon.OutputAccount{
					string(remote): {Address: remote, GasUsed: remoteUsed, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: forwarded, GasLocked: locked}}},
				},
			}
			require.Equal(t, intrinsic, owner.ComputeGasLimit(tx))
			// Independent ordinary nominal partition arithmetic.
			processing := provided - remaining - forwarded - locked + remoteUsed - intrinsic
			if !row.localSource {
				processing -= row.builtin
			}
			rewardGas := processing - remoteUsed
			if row.localSource {
				rewardGas -= row.builtin
			}
			wantFee := processing * processPrice
			if row.localSource {
				wantFee += intrinsic * price
			}
			wantReward := rewardReference(rewardGas, processPrice, flags.IsFlagEnabledInEpoch(common.StakingV2FlagAfterEpoch, epoch))
			gotFee, gotReward := sc.computeTotalConsumedFeeAndDevRwd(tx, output, row.builtin)
			require.Equal(t, new(big.Int).SetUint64(wantFee), gotFee)
			require.Equal(t, wantReward, gotReward)
			require.Equal(t, provided, tx.GasLimit)
			require.Equal(t, remaining, output.GasRemaining)
			require.Equal(t, forwarded, output.OutputAccounts[string(remote)].OutputTransfers[0].GasLimit)
			require.Equal(t, locked, output.OutputAccounts[string(remote)].OutputTransfers[0].GasLocked)
			t.Logf("ordinary SC fee view epoch=%d row=%q builtin=%d processing=%d fee=%s reward=%s", epoch, row.name, row.builtin, processing, gotFee, gotReward)
		}

		// A detached ordinary SCR uses the native processing-only category.
		scr := &smartContractResult.SmartContractResult{SndAddr: local, RcvAddr: contract, Value: big.NewInt(0), GasLimit: provided, GasPrice: price}
		scrOutput := &vmcommon.VMOutput{GasRemaining: remaining}
		gotFee, gotReward := sc.computeTotalConsumedFeeAndDevRwd(scr, scrOutput, 0)
		processing := provided - remaining
		require.Equal(t, new(big.Int).SetUint64(processing*processPrice), gotFee)
		require.Equal(t, rewardReference(processing, processPrice, flags.IsFlagEnabledInEpoch(common.StakingV2FlagAfterEpoch, epoch)), gotReward)
		t.Logf("ordinary SC fee view epoch=%d row=%q builtin=0 processing=%d fee=%s reward=%s", epoch, "result display", processing, gotFee, gotReward)
	}
}

// Metadata-only projection of an ordinary row. The hash is computed by the
// native logging helper and the log is never published or used as evidence.
func TestQualF6OrdinaryNativeSCReportMetadata(t *testing.T) {
	marshaller := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	sc := &scProcessor{marshalizer: marshaller, hasher: hasher}
	sender, recipient := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	tx := &transaction.Transaction{SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(0), Data: []byte("ordinary display"), Nonce: 1}
	raw, err := marshaller.Marshal(tx)
	require.NoError(t, err)
	hash := sc.computeTxHashUnsafe(tx)
	require.Equal(t, hasher.Compute(string(raw)), hash)
	projection := createCompleteEventLog(tx, hash)
	require.Equal(t, []byte(core.CompletedTxEventIdentifier), projection.Identifier)
	require.Equal(t, recipient, projection.Address)
	require.Equal(t, [][]byte{hash}, projection.Topics)

	previousRow := []byte("prior display row")
	scr := &smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: recipient, PrevTxHash: previousRow, Value: big.NewInt(0)}
	result := createCompleteEventLog(scr, hash)
	require.Equal(t, [][]byte{previousRow}, result.Topics)
	require.Equal(t, recipient, result.Address)
	current := &vmcommon.VMOutput{Logs: []*vmcommon.LogEntry{result}}
	prior := &vmcommon.VMOutput{Logs: []*vmcommon.LogEntry{projection}}
	mergeVMOutputLogs(current, prior)
	require.Equal(t, []*vmcommon.LogEntry{projection, result}, current.Logs)
	require.Equal(t, []*vmcommon.LogEntry{projection}, prior.Logs)
	stillRaw, err := marshaller.Marshal(tx)
	require.NoError(t, err)
	require.Equal(t, raw, stillRaw)
}
