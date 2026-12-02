package vm

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	txdata "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/factory"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/throttle"
	"github.com/multiversx/mx-chain-go/state"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// The ordinary component has no finality evidence consumption. A dependency
// consulted unexpectedly must fail rather than approve anything.
type qualF3OrdinaryNoEvidence struct{}

func (*qualF3OrdinaryNoEvidence) Header(uint32, []byte) (data.HeaderHandler, error) {
	return nil, errors.New("unexpected header dependency for ordinary execution")
}
func (*qualF3OrdinaryNoEvidence) Proof(uint32, []byte) (data.HeaderProofHandler, error) {
	return nil, errors.New("unexpected proof dependency for ordinary execution")
}
func (*qualF3OrdinaryNoEvidence) ExecutionResult([]byte, uint32) ([]byte, error) {
	return nil, errors.New("unexpected execution result dependency for ordinary execution")
}
func (*qualF3OrdinaryNoEvidence) IsInterfaceNil() bool { return false }

// Test paired native DRWA-enabled processor worlds. The metachain owner
// records the ordinary predecessor in its own rooted store, not in the
// execution shard. Ordinary user transactions execute on their respective
// shard. Native gas, fee and block-size counter components are observed;
// this deliberately does not claim network carriage or joined block capacity.
func TestQualF3R1OrdinaryNativeTransfersAndCall(t *testing.T) {
	cfg, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	profile, err := toml.LoadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	require.Equal(t, true, profile.Get("DRWASyntheticLifecycle.ClassifiedSyntheticQualification"))
	entries, err := drwa.MetaLinkWindowEntries(uint64(profile.Get("DRWASyntheticLifecycle.MaxCertificateValidityMilliseconds").(int64)), cfg.GeneralSettings.ChainParametersByEpoch)
	require.NoError(t, err)
	metaRoots := make([][]byte, 0, 2)
	projectedRoots := make([][]byte, 0, 2)
	ordinary := &qualSP218SWorld{drwa: qualSP218STx(t, true), native: qualSP218STx(t, true)}
	qualSP218SWorldSeed(t, ordinary)
	type outcome struct {
		roots                                               [][]byte
		fees, devFees                                       []string
		gasProvided, gasRefunded, gasPenalized, vmRemaining []uint64
		capacity                                            []int
		results                                             [][]data.TransactionHandler
		logs                                                [][]data.LogDataHandler
	}
	outcomes := make([]outcome, 0, 2)
	for i, ctx := range []*VMTestContext{ordinary.native, ordinary.drwa} {
		meta := integrationtests.CreateInMemoryShardAccountsDB()
		acc, loadErr := meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		// Same existing provisioned-system-account fixture as
		// process/drwa/qual_drwa_protected_state_test.go. A previously
		// empty data trie has a distinct native representation after
		// insertion/removal; the provisioned comparison avoids that artifact.
		systemFixture := acc.(state.UserAccountHandler)
		require.NoError(t, systemFixture.SaveKeyValue([]byte("ordinary-existing-leaf"), []byte("untouched")))
		require.NoError(t, systemFixture.SaveKeyValue([]byte("ELRONDDRWA@membershipIndex@count"), make([]byte, 8)))
		require.NoError(t, meta.SaveAccount(acc))
		preRoot, commitErr := meta.Commit()
		require.NoError(t, commitErr)
		parent := &block.MetaBlockV3{LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{RootHash: preRoot}}}}
		parentHash, hashErr := core.CalculateHash(integrationtests.TestMarshalizer, integrationtests.TestHasher, parent)
		require.NoError(t, hashErr)
		header := &block.MetaBlockV3{Nonce: 1, PrevHash: parentHash}
		headerHash, hashErr := core.CalculateHash(integrationtests.TestMarshalizer, integrationtests.TestHasher, header)
		require.NoError(t, hashErr)
		exclusions, exclusionErr := common.NewConfiguredRoundExclusionHandler(cfg)
		require.NoError(t, exclusionErr)
		slots := uint64(0)
		if i == 1 {
			slots = entries
		}
		owner, ownerErr := drwa.NewFinalityImport(drwa.ArgsFinalityImport{
			Accounts: meta, Marshaller: integrationtests.TestMarshalizer, Hasher: integrationtests.TestHasher,
			SelfShardID: core.MetachainShardId, MetaLinkEntries: slots,
			Source: &qualF3OrdinaryNoEvidence{}, Validator: &processMocks.HeaderValidatorMock{},
			Proofs:    &consensusMock.HeaderSigVerifierMock{VerifyHeaderProofCalled: func(data.HeaderProofHandler) error { return errors.New("unexpected proof") }},
			Integrity: &processMock.HeaderIntegrityVerifierStub{}, Exclusions: exclusions, MaxRecordBytes: 4096, // approved synthetic Q4 bound
		})
		require.NoError(t, ownerErr)
		ctx.CreateBlockStarted()
		ctx.GasHandler.Init()
		throttler, capacityErr := throttle.NewBlockSizeThrottle(cfg.BlockSizeThrottleConfig.MinSizeInBytes, cfg.BlockSizeThrottleConfig.MaxSizeInBytes)
		require.NoError(t, capacityErr)
		capacity, capacityErr := preprocess.NewBlockSizeComputation(integrationtests.TestMarshalizer, throttler, cfg.BlockSizeThrottleConfig.MaxSizeInBytes)
		require.NoError(t, capacityErr)
		capacity.Init()
		maxTxs := capacity.MaxTransactionsInOneMiniblock()
		require.NoError(t, owner.BeginBlock(header, headerHash))
		require.Zero(t, ctx.GasHandler.TotalGasProvided())
		require.Zero(t, ctx.GasHandler.TotalGasRefunded())
		require.Zero(t, ctx.GasHandler.TotalGasPenalized())
		require.Zero(t, ctx.TxFeeHandler.GetAccumulatedFees().Sign())
		require.False(t, capacity.IsMaxBlockSizeWithoutThrottleReached(1, maxTxs))
		metaRoot, commitErr := meta.Commit()
		require.NoError(t, commitErr)
		owner.EndBlock(true)
		metaRoots = append(metaRoots, metaRoot)

		// Deploy the existing normal counter WASM as preparation; it is
		// identical in both worlds. No transaction is submitted externally.
		raw, readErr := os.ReadFile("wasm/testdata/counter/output/counter_old.wasm")
		require.NoError(t, readErr)
		nonce := qualSP218SNonce(t, ctx, qualSP218SSender)
		scAddress, addressErr := ctx.BlockchainHook.NewAddress(qualSP218SSender, nonce, factory.WasmVirtualMachine)
		require.NoError(t, addressErr)
		deploy := CreateDeployTx(qualSP218SSender, nonce, big.NewInt(0), qualSP218SGasPrice, 600_000, hex.EncodeToString(raw)+"@0500@0102")
		code, txErr := ctx.TxProcessor.ProcessTransaction(deploy)
		require.NoError(t, txErr)
		require.Equal(t, vmcommon.Ok, code)
		_, commitErr = ctx.Accounts.Commit()
		require.NoError(t, commitErr)
		ctx.CreateBlockStarted()
		ctx.GasHandler.Init()
		ctx.TxsLogsProcessor.Clean()
		ctx.CleanIntermediateTransactions(t)
		// Counter components receive exactly the same accepted transactions.
		// The native processor records refunds/penalties and the native
		// gas calculator computes provision from the actual transaction.
		out := outcome{}
		receiverBefore := new(big.Int).Set(qualSP218SEGLD(t, ctx, qualSP218SReceiver))
		for j, build := range []func(uint64) *txdata.Transaction{
			func(n uint64) *txdata.Transaction {
				return CreateTx(qualSP218SSender, qualSP218SReceiver, n, big.NewInt(7), qualSP218SGasPrice, 600_000, "")
			},
			qualSP218STransfer(qualSP218SOrdinary, 10, 600_000),
			func(n uint64) *txdata.Transaction {
				return CreateTx(qualSP218SSender, scAddress, n, big.NewInt(0), qualSP218SGasPrice, 600_000, "increment")
			},
		} {
			tx := build(qualSP218SNonce(t, ctx, qualSP218SSender))
			hash, hashErr := core.CalculateHash(ctx.Marshalizer, integrationtests.TestHasher, tx)
			require.NoError(t, hashErr)
			shardID := ctx.ShardCoordinator.SelfId()
			gas, _, gasErr := ctx.GasHandler.ComputeGasProvidedByTx(shardID, shardID, tx)
			require.NoError(t, gasErr)
			require.Positive(t, gas)
			require.LessOrEqual(t, tx.GasLimit, ctx.EconomicsData.MaxGasLimitPerTx())
			require.LessOrEqual(t, ctx.GasHandler.TotalGasProvided()+gas, ctx.EconomicsData.MaxGasLimitPerBlock(shardID))
			require.False(t, capacity.IsMaxBlockSizeReached(0, 1))
			ctx.GasHandler.SetGasProvided(gas, hash)
			code, txErr := ctx.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, txErr)
			require.Equal(t, vmcommon.Ok, code)
			if j == 0 {
				require.Equal(t, new(big.Int).Add(receiverBefore, big.NewInt(7)), qualSP218SEGLD(t, ctx, qualSP218SReceiver))
				capacity.AddNumMiniBlocks(1)
			}
			capacity.AddNumTxs(1)
			root, commitErr := ctx.Accounts.Commit()
			require.NoError(t, commitErr)
			out.roots = append(out.roots, root)
			out.fees = append(out.fees, ctx.TxFeeHandler.GetAccumulatedFees().String())
			out.devFees = append(out.devFees, ctx.TxFeeHandler.GetDeveloperFees().String())
			out.gasProvided = append(out.gasProvided, ctx.GasHandler.TotalGasProvided())
			out.gasRefunded = append(out.gasRefunded, ctx.GasHandler.TotalGasRefunded())
			out.gasPenalized = append(out.gasPenalized, ctx.GasHandler.TotalGasPenalized())
			out.vmRemaining = append(out.vmRemaining, ctx.GetGasRemaining())
			require.False(t, capacity.IsMaxBlockSizeWithoutThrottleReached(0, maxTxs-j-1))
			require.True(t, capacity.IsMaxBlockSizeWithoutThrottleReached(0, maxTxs-j))
			out.capacity = append(out.capacity, maxTxs-j-1)
			out.results = append(out.results, append([]data.TransactionHandler(nil), ctx.GetIntermediateTransactions(t)...))
			out.logs = append(out.logs, append([]data.LogDataHandler(nil), ctx.TxsLogsProcessor.GetAllCurrentLogs()...))
			ctx.CleanIntermediateTransactions(t)
			ctx.TxsLogsProcessor.Clean()
		}
		require.EqualValues(t, 90, qualSP218SToken(t, ctx, qualSP218SSender, qualSP218SOrdinary))
		require.EqualValues(t, 10, qualSP218SToken(t, ctx, qualSP218SReceiver, qualSP218SOrdinary))
		c, loadErr := ctx.Accounts.GetExistingAccount(scAddress)
		require.NoError(t, loadErr)
		counterKey := make([]byte, 32)
		copy(counterKey, []byte("mycounter"))
		counter, _, readErr := c.(state.UserAccountHandler).RetrieveValue(counterKey)
		require.NoError(t, readErr)
		require.EqualValues(t, 2, new(big.Int).SetBytes(counter).Uint64())
		stableRoot, rootErr := meta.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, metaRoot, stableRoot)
		// After all three transactions, observe the still-retained R1 slot
		// and compare the disposable metachain
		// state after removing precisely that slot (no production mutation).
		key := binary.BigEndian.AppendUint64([]byte(core.ProtectedKeyPrefix+"DRWA@metaLinkR1@"), 0)
		retained, readErr := meta.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, readErr)
		system := retained.(state.UserAccountHandler)
		if i == 0 {
			require.Equal(t, preRoot, metaRoot)
		} else {
			value, _, readErr := system.RetrieveValue(key)
			require.NoError(t, readErr)
			require.Equal(t, append(binary.BigEndian.AppendUint64(nil, 0), parentHash...), value)
			require.NoError(t, system.SaveKeyValue(key, nil))
			require.NoError(t, meta.SaveAccount(system))
		}
		projected, projectErr := meta.Commit()
		require.NoError(t, projectErr)
		projectedRoots = append(projectedRoots, projected)
		outcomes = append(outcomes, out)
	}
	require.NotEqual(t, metaRoots[0], metaRoots[1])
	require.Equal(t, projectedRoots[0], projectedRoots[1])
	require.Equal(t, outcomes[0], outcomes[1])
	t.Logf("native ordinary gas provision=%v refund=%v penalty=%v fees=%v remaining tx capacity=%v", outcomes[0].gasProvided, outcomes[0].gasRefunded, outcomes[0].gasPenalized, outcomes[0].fees, outcomes[0].capacity)
}
