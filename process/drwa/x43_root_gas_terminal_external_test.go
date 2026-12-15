package drwa_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519/singlesig"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txowner "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The signed source original funds terminal phase work in gas units. The
// metachain native owner may not retain an asset balance.
func TestC8GasTerminalSignedV2PayerConservation(t *testing.T) {
	payload, destination := drwa.X43RootGasFinalDestinationForTest(t)
	runC8SignedOriginal(t, payload, destination, false)
}

func TestC8GasStartSignedV2NativeFanout(t *testing.T) {
	payload, destination := drwa.X43RootGasStartDestinationForTest(t)
	runC8SignedOriginal(t, payload, destination, true)
}

func runC8SignedOriginal(t *testing.T, payload []byte,
	destination func(*transaction.Transaction) ([]data.TransactionHandler, *big.Int), fanout bool) {
	t.Helper()
	cfg, err := common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	src, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(0, cfg.EnableEpochs, 1)
	require.NoError(t, err)
	defer src.Close()
	src.EpochNotifier.CheckEpoch(&block.Header{Epoch: max(1, cfg.EnableEpochs.SCProcessorV2EnableEpoch)})
	keys := signing.NewKeyGenerator(ed25519.NewEd25519())
	signer := &singlesig.Ed25519Signer{}
	var keyBytes []byte
	var key crypto.PrivateKey
	// Generate a source-shard user account, not a metachain contract account.
	for {
		private, public := keys.GeneratePair()
		address, e := public.ToByteArray()
		require.NoError(t, e)
		if src.ShardCoordinator.ComputeId(address) == 0 && !core.IsSmartContractAddress(address) && !core.IsSystemAccountAddress(address) {
			key, keyBytes = private, address
			break
		}
	}
	account, err := src.Accounts.LoadAccount(keyBytes)
	require.NoError(t, err)
	payer := account.(state.UserAccountHandler)
	require.NoError(t, payer.AddToBalance(big.NewInt(1_000_000_000_000_000_000))) // TEST-ONLY balance.
	require.NoError(t, src.Accounts.SaveAccount(payer))
	_, err = src.Accounts.Commit()
	require.NoError(t, err)
	src.CreateBlockStarted()
	before := new(big.Int).Set(payer.GetBalance())
	tx := &transaction.Transaction{Nonce: payer.GetNonce(), Value: big.NewInt(0), SndAddr: bytes.Clone(keyBytes),
		RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: src.EconomicsData.MinGasPrice(), GasLimit: 60_000_000,
		Data: payload, ChainID: integrationTests.ChainID, Version: core.InitialVersionOfTransaction}
	message, err := tx.GetDataForSigning(integrationTests.TestAddressPubkeyConverter, integrationTests.TestTxSignMarshalizer, integrationTests.TestTxSignHasher)
	require.NoError(t, err)
	tx.Signature, err = signer.Sign(key, message)
	require.NoError(t, err)
	raw, err := src.Marshalizer.Marshal(tx)
	require.NoError(t, err)
	intercepted, err := txowner.NewInterceptedTransaction(raw, src.Marshalizer, integrationTests.TestTxSignMarshalizer,
		integrationTests.TestHasher, keys, signer, integrationTests.TestAddressPubkeyConverter,
		src.ShardCoordinator, src.EconomicsData, &testscommon.WhiteListHandlerStub{}, smartContract.NewArgumentParser(),
		integrationTests.ChainID, src.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag),
		integrationTests.TestTxSignHasher, versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), src.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	require.NoError(t, src.TxProcessor.VerifyTransaction(tx))
	code, err := src.TxProcessor.ProcessTransaction(tx)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	fullPrepay := src.EconomicsData.ComputeTxFee(tx)
	account, err = src.Accounts.GetExistingAccount(keyBytes)
	require.NoError(t, err)
	debit := new(big.Int).Sub(before, account.(state.UserAccountHandler).GetBalance())
	t.Logf("X43_C8_SOURCE prepay=%s debit=%s source_accumulated_fee=%s", fullPrepay, debit, src.TxFeeHandler.GetAccumulatedFees())
	require.Equal(t, fullPrepay, debit, "native source must debit only the full gas prepay")
	originalHash, err := core.CalculateHash(src.Marshalizer, integrationTests.TestHasher, tx)
	require.NoError(t, err)
	results, destinationFee := destination(tx)
	require.NotEmpty(t, results, "V2 destination must publish a result for the same original")
	if fanout {
		shards := make(map[uint32]struct{})
		for _, item := range results {
			result, ok := item.(*smartContractResult.SmartContractResult)
			if !ok || !bytes.HasPrefix(result.Data, []byte(drwa.RootNativeReplicaFunctionName+"@")) {
				continue
			}
			require.Equal(t, originalHash, result.OriginalTxHash)
			require.Equal(t, core.ESDTSCAddress, result.SndAddr)
			require.Zero(t, result.Value.Sign())
			require.Equal(t, uint64(100), result.GasLimit)
			shards[src.ShardCoordinator.ComputeId(result.RcvAddr)] = struct{}{}
		}
		require.Equal(t, map[uint32]struct{}{0: {}, 1: {}, 2: {}}, shards,
			"one paid native result must reach each selected shard")
		t.Logf("X43_C8_FANOUT source_prepaid=%s destination_source_fee=%s shard_results=%d", fullPrepay, destinationFee, len(shards))
		return
	}
	for _, item := range results {
		result, ok := item.(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		require.Equal(t, originalHash, result.OriginalTxHash)
		t.Logf("X43_C8_RESULT gas_limit=%d value=%s source_shard=%d destination_shard=%d", result.GasLimit, result.Value,
			src.ShardCoordinator.ComputeId(result.SndAddr), src.ShardCoordinator.ComputeId(result.RcvAddr))
		code, err = src.ScProcessor.ProcessSmartContractResult(result)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
	}
	account, err = src.Accounts.GetExistingAccount(keyBytes)
	require.NoError(t, err)
	final := new(big.Int).Set(account.(state.UserAccountHandler).GetBalance())
	consumed := new(big.Int).Sub(before, final)
	sourceFee := src.TxFeeHandler.GetAccumulatedFees()
	t.Logf("X43_C8_CONSERVATION prepaid=%s source_fee=%s destination_fee=%s final_debit=%s", fullPrepay, sourceFee, destinationFee, consumed)
	require.Equal(t, new(big.Int).Add(sourceFee, destinationFee), consumed,
		"payer net debit must equal consumed gas fees, with no asset deposit")
}
