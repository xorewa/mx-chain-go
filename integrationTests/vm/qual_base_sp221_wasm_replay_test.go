package vm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Real ordinary counter WASM, native transaction processor, native journal
// and publication observations. This is local replay, not authenticated
// block replacement, protected admission or physical recovery.
func TestQualBaseSP221OrdinaryWasmReplay(t *testing.T) {
	type observation struct {
		root                                              []byte
		counter                                           []byte
		nonce                                             uint64
		balance, fees, developerFees                      string
		gasProvided, gasRefunded, gasPenalized, remaining uint64
		results                                           []data.TransactionHandler
		logs                                              []data.LogDataHandler
	}
	raw, err := os.ReadFile("wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	var plain observation
	for _, on := range []bool{false, true} {
		ctx := qualSP218STx(t, on)
		sender := qualSP218SSender
		account, err := ctx.Accounts.LoadAccount(sender)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1_000_000_000_000)))
		require.NoError(t, ctx.Accounts.SaveAccount(account))
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
		nonce := qualSP218SNonce(t, ctx, sender)
		address, err := ctx.BlockchainHook.NewAddress(sender, nonce, factory.WasmVirtualMachine)
		require.NoError(t, err)
		deploy := CreateDeployTx(sender, nonce, big.NewInt(0), qualSP218SGasPrice, 600_000, hex.EncodeToString(raw)+"@0500@0102")
		code, err := ctx.TxProcessor.ProcessTransaction(deploy)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		before, err := ctx.Accounts.Commit()
		require.NoError(t, err)
		before = bytes.Clone(before)
		counter := func() []byte {
			a, e := ctx.Accounts.GetExistingAccount(address)
			require.NoError(t, e)
			key := make([]byte, 32)
			copy(key, []byte("mycounter"))
			value, _, e := a.(state.UserAccountHandler).RetrieveValue(key)
			require.NoError(t, e)
			return bytes.Clone(value)
		}
		require.EqualValues(t, 1, new(big.Int).SetBytes(counter()).Uint64())
		nonce = qualSP218SNonce(t, ctx, sender)
		beforeBalance := new(big.Int).Set(qualSP218SEGLD(t, ctx, sender))
		run := func() observation {
			t.Helper()
			ctx.CreateBlockStarted()
			ctx.GasHandler.Init()
			ctx.TxsLogsProcessor.Clean()
			ctx.CleanIntermediateTransactions(t)
			tx := CreateTx(sender, address, nonce, big.NewInt(0), qualSP218SGasPrice, 600_000, "increment")
			hash, e := core.CalculateHash(ctx.Marshalizer, integrationtests.TestHasher, tx)
			require.NoError(t, e)
			shard := ctx.ShardCoordinator.SelfId()
			gas, _, e := ctx.GasHandler.ComputeGasProvidedByTx(shard, shard, tx)
			require.NoError(t, e)
			require.Positive(t, gas)
			ctx.GasHandler.SetGasProvided(gas, hash)
			code, e := ctx.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, code)
			require.EqualValues(t, 2, new(big.Int).SetBytes(counter()).Uint64())
			require.Equal(t, nonce+1, qualSP218SNonce(t, ctx, sender))
			require.Positive(t, ctx.TxFeeHandler.GetAccumulatedFees().Sign())
			require.Positive(t, ctx.Accounts.JournalLen())
			root, e := ctx.Accounts.Commit()
			require.NoError(t, e)
			require.NotEqual(t, before, root)
			require.Zero(t, ctx.Accounts.JournalLen())
			return observation{root: bytes.Clone(root), counter: counter(), nonce: qualSP218SNonce(t, ctx, sender),
				balance: qualSP218SEGLD(t, ctx, sender).String(), fees: ctx.TxFeeHandler.GetAccumulatedFees().String(), developerFees: ctx.TxFeeHandler.GetDeveloperFees().String(),
				gasProvided: ctx.GasHandler.TotalGasProvided(), gasRefunded: ctx.GasHandler.TotalGasRefunded(), gasPenalized: ctx.GasHandler.TotalGasPenalized(), remaining: ctx.GetGasRemaining(),
				results: append([]data.TransactionHandler(nil), ctx.GetIntermediateTransactions(t)...), logs: append([]data.LogDataHandler(nil), ctx.TxsLogsProcessor.GetAllCurrentLogs()...)}
		}
		first := run()
		require.NoError(t, ctx.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
		restored, err := ctx.Accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, restored)
		require.Zero(t, ctx.Accounts.JournalLen())
		require.Equal(t, nonce, qualSP218SNonce(t, ctx, sender))
		require.Equal(t, beforeBalance, qualSP218SEGLD(t, ctx, sender))
		require.EqualValues(t, 1, new(big.Int).SetBytes(counter()).Uint64())
		second := run()
		require.Equal(t, first, second, "ordinary native reexecution must exactly reproduce the observations")
		if !on {
			plain = first
		} else {
			require.Equal(t, plain, first, "ordinary classifier wiring must not change execution")
		}
	}
}
