package vm

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/factory"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Execute every ordinary transaction in a retained local body through the
// native transaction preprocessor and real WASM executor. These are local
// execution inputs, not authenticated consensus or scheduler receipts.
func TestQualBaseSP221RetainedOrdinaryBodyReplay(t *testing.T) {
	type record struct {
		key string
		raw []byte
	}
	type observation struct {
		root                         []byte
		outputs, receipts, logs      []record
		fees, developerFees, balance string
		gas, refunded, penalized     uint64
		nonce                        uint64
	}
	wasm, err := os.ReadFile("wasm/testdata/counter/output/counter_old.wasm")
	require.NoError(t, err)
	var ordinary observation
	for _, enabled := range []bool{false, true} {
		ctx := qualSP218STx(t, enabled)
		sender := qualSP218SSender
		user, err := ctx.Accounts.LoadAccount(sender)
		require.NoError(t, err)
		require.NoError(t, user.(state.UserAccountHandler).AddToBalance(big.NewInt(1_000_000_000_000)))
		require.NoError(t, ctx.Accounts.SaveAccount(user))
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
		address, err := ctx.BlockchainHook.NewAddress(sender, 0, factory.WasmVirtualMachine)
		require.NoError(t, err)
		before, err := ctx.Accounts.RootHash()
		require.NoError(t, err)
		before = bytes.Clone(before)
		nonce := qualSP218SNonce(t, ctx, sender)
		beforeBalance := new(big.Int).Set(qualSP218SEGLD(t, ctx, sender))
		parser, err := parsers.NewESDTTransferParser(ctx.Marshalizer)
		require.NoError(t, err)
		types, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
			PubkeyConverter: pubkeyConv, ShardCoordinator: ctx.ShardCoordinator,
			BuiltInFunctions: ctx.BlockchainHook.(*hooks.BlockChainHookImpl).GetBuiltinFunctionsContainer(),
			ArgumentParser:   parsers.NewCallArgsParser(), ESDTTransferParser: parser,
			EnableEpochsHandler: ctx.EnableEpochsHandler,
		})
		require.NoError(t, err)
		balance, err := preprocess.NewBalanceComputation()
		require.NoError(t, err)
		pp, err := preprocess.NewTransactionPreprocessor(preprocess.ArgsTransactionPreProcessor{
			BasePreProcessorArgs: preprocess.BasePreProcessorArgs{
				DataPool: &testscommon.ShardedDataStub{}, Store: &storageMock.ChainStorerStub{},
				Hasher: integrationtests.TestHasher, Marshalizer: ctx.Marshalizer,
				ShardCoordinator: ctx.ShardCoordinator, Accounts: ctx.Accounts, AccountsProposal: ctx.Accounts,
				OnRequestTransaction: func(uint32, [][]byte) {}, GasHandler: ctx.GasHandler,
				PubkeyConverter: pubkeyConv, BlockSizeComputation: &testscommon.BlockSizeComputationStub{},
				BalanceComputation: balance, ProcessedMiniBlocksTracker: &testscommon.ProcessedMiniBlocksTrackerStub{},
				TxExecutionOrderHandler: ordering.NewOrderedCollection(), EconomicsFee: ctx.EconomicsData,
				EnableEpochsHandler: ctx.EnableEpochsHandler, EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
				EpochNotifier: ctx.EpochNotifier, RoundNotifier: &epochNotifier.RoundNotifierStub{},
			},
			TxProcessor: ctx.TxProcessor, BlockTracker: &processMock.BlockTrackerMock{},
			BlockType: block.TxBlock, TxTypeHandler: types, ScheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{},
			TxCacheSelectionConfig: config.TxCacheSelectionConfig{
				SelectionGasBandwidthIncreasePercent: 400, SelectionGasBandwidthIncreaseScheduledPercent: 260,
				SelectionGasRequested: 10_000_000_000, SelectionMaxNumTxs: 30000, SelectionLoopDurationCheckInterval: 10,
			}, TxVersionCheckerHandler: &testscommon.TxVersionCheckerStub{},
		})
		require.NoError(t, err)
		shard := ctx.ShardCoordinator.SelfId()
		txs := []*transaction.Transaction{
			CreateDeployTx(sender, nonce, big.NewInt(0), qualSP218SGasPrice, 600_000, hex.EncodeToString(wasm)+"@0500@0102"),
			CreateTx(sender, address, nonce+1, big.NewInt(0), qualSP218SGasPrice, 600_000, "increment"),
			CreateTx(sender, address, nonce+2, big.NewInt(0), qualSP218SGasPrice, 600_000, "increment"),
			CreateTx(sender, qualSP218SReceiver, nonce+3, big.NewInt(7), qualSP218SGasPrice, 100_000, ""),
		}
		mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard}
		retained := make([][]byte, len(txs))
		for i, tx := range txs {
			retained[i], err = ctx.Marshalizer.Marshal(tx)
			require.NoError(t, err)
			h, err := core.CalculateHash(ctx.Marshalizer, integrationtests.TestHasher, tx)
			require.NoError(t, err)
			mb.TxHashes = append(mb.TxHashes, h)
		}
		bodyBytes, err := ctx.Marshalizer.Marshal(&block.Body{MiniBlocks: []*block.MiniBlock{mb}})
		require.NoError(t, err)
		headerBytes, err := ctx.Marshalizer.Marshal(&block.Header{Nonce: 1, Round: 1, ShardID: shard, RandSeed: []byte("ordinary-local-round"), PrevRandSeed: []byte("ordinary-local-previous")})
		require.NoError(t, err)
		reset := func() {
			ctx.CreateBlockStarted()
			ctx.GasHandler.Init()
			ctx.TxsLogsProcessor.Clean()
			ctx.CleanIntermediateTransactions(t)
			pp.CreateBlockStarted()
			balance.Init()
		}
		load := func(n int) (*block.Header, *block.Body) {
			var body block.Body
			var header block.Header
			require.NoError(t, ctx.Marshalizer.Unmarshal(&body, bodyBytes))
			require.NoError(t, ctx.Marshalizer.Unmarshal(&header, headerBytes))
			var entries []data.TransactionHandler
			for i := 0; i < n; i++ {
				tx := &transaction.Transaction{}
				require.NoError(t, ctx.Marshalizer.Unmarshal(tx, retained[i]))
				entries = append(entries, tx)
			}
			pp.AddTransactions(entries)
			return &header, &body
		}
		reset()
		h, b := load(len(retained) - 1)
		beforeDevFees := new(big.Int).Set(ctx.TxFeeHandler.GetDeveloperFees())
		beforeProvided := ctx.GasHandler.TotalGasProvided()
		beforeScheduled := ctx.GasHandler.TotalGasProvidedAsScheduled()
		beforeCombined := ctx.GasHandler.TotalGasProvidedWithScheduled()
		beforeRefunded := ctx.GasHandler.TotalGasRefunded()
		beforePenalized := ctx.GasHandler.TotalGasPenalized()
		require.ErrorIs(t, pp.ProcessBlockTransactions(h, b, func() bool { return true }), process.ErrMissingTransaction)
		root, err := ctx.Accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, root)
		require.Zero(t, ctx.Accounts.JournalLen())
		require.Empty(t, ctx.GetIntermediateTransactions(t))
		require.Empty(t, ctx.TxsLogsProcessor.GetAllCurrentLogs())
		require.Zero(t, ctx.TxFeeHandler.GetAccumulatedFees().Sign())
		require.Equal(t, beforeDevFees, ctx.TxFeeHandler.GetDeveloperFees())
		require.Equal(t, beforeProvided, ctx.GasHandler.TotalGasProvided())
		require.Equal(t, beforeScheduled, ctx.GasHandler.TotalGasProvidedAsScheduled())
		require.Equal(t, beforeCombined, ctx.GasHandler.TotalGasProvidedWithScheduled())
		require.Equal(t, beforeRefunded, ctx.GasHandler.TotalGasRefunded())
		require.Equal(t, beforePenalized, ctx.GasHandler.TotalGasPenalized())
		run := func() observation {
			reset()
			h, b := load(len(retained))
			require.NoError(t, pp.ProcessBlockTransactions(h, b, func() bool { return true }))
			require.Equal(t, nonce+4, qualSP218SNonce(t, ctx, sender))
			require.Equal(t, big.NewInt(7), qualSP218SEGLD(t, ctx, qualSP218SReceiver))
			contract, err := ctx.Accounts.GetExistingAccount(address)
			require.NoError(t, err)
			key := make([]byte, 32)
			copy(key, []byte("mycounter"))
			counter, _, err := contract.(state.UserAccountHandler).RetrieveValue(key)
			require.NoError(t, err)
			require.EqualValues(t, 3, new(big.Int).SetBytes(counter).Uint64())
			require.Positive(t, ctx.Accounts.JournalLen())
			root, err := ctx.Accounts.Commit()
			require.NoError(t, err)
			require.NotEqual(t, before, root)
			require.Zero(t, ctx.Accounts.JournalLen())
			got := observation{root: bytes.Clone(root),
				fees: ctx.TxFeeHandler.GetAccumulatedFees().String(), developerFees: ctx.TxFeeHandler.GetDeveloperFees().String(),
				balance: qualSP218SEGLD(t, ctx, sender).String(), gas: ctx.GasHandler.TotalGasProvided(),
				refunded: ctx.GasHandler.TotalGasRefunded(), penalized: ctx.GasHandler.TotalGasPenalized(), nonce: qualSP218SNonce(t, ctx, sender)}
			for _, result := range ctx.GetIntermediateTransactions(t) {
				raw, err := ctx.Marshalizer.Marshal(result)
				require.NoError(t, err)
				hash := integrationtests.TestHasher.Compute(string(raw))
				if r, ok := result.(*receipt.Receipt); ok {
					require.Contains(t, mb.TxHashes, r.TxHash)
					got.receipts = append(got.receipts, record{string(hash), raw})
				} else {
					got.outputs = append(got.outputs, record{string(hash), raw})
				}
			}
			for _, log := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
				raw, err := ctx.Marshalizer.Marshal(log.GetLogHandler())
				require.NoError(t, err)
				got.logs = append(got.logs, record{log.GetTxHash(), raw})
			}
			// This ordinary same-shard fixture does not require a cross-shard SCR.
			// Compare the complete observed result set, including an empty set.
			require.Positive(t, ctx.TxFeeHandler.GetAccumulatedFees().Sign())
			require.Positive(t, got.gas)
			require.NotEmpty(t, got.receipts)
			require.NotEmpty(t, got.logs)
			return got
		}
		first := run()
		require.NoError(t, ctx.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
		root, err = ctx.Accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, root)
		require.Zero(t, ctx.Accounts.JournalLen())
		require.Equal(t, beforeBalance, qualSP218SEGLD(t, ctx, sender))
		require.Equal(t, first, run())
		if !enabled {
			ordinary = first
		} else {
			require.Equal(t, ordinary, first)
		}
	}
}
