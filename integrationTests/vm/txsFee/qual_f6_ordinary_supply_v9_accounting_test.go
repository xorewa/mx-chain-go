package txsFee

import (
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeVM "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	testdb "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary native monetary regression using the existing local mint/burn
// transaction fixture, actual tracked V9 built-in schedule and original fee
// owner. No DRWA deployment, classification, authority, protected operation
// or network transaction is part of this fixture. Independently expected fees
// use the upstream fixture's MinGasLimit=1, GasPerDataByte=1 and modifier=1;
// the ordinary intrinsic values are from the tracked V9 BuiltInCost table.
func TestQualF6OrdinaryLocalMintBurnV9Accounting(t *testing.T) {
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
	c, err := vm.CreatePreparedTxProcessorWithVMsWithShardCoordinatorDBAndGasAndRoundConfig(
		cfg.EnableEpochs, coord, testdb.CreateStorer(t.TempDir()), schedule, testscommon.GetDefaultRoundsConfig(), 1)
	require.NoError(t, err)
	t.Cleanup(c.Close)
	setNewEpochOnContext(c, epoch)
	require.True(t, c.EnableEpochsHandler.IsFlagEnabled(common.SCProcessorV2Flag))
	require.EqualValues(t, 50000, c.GasSchedule.LatestGasSchedule()[common.BuiltInCost][core.BuiltInFunctionESDTLocalMint])
	require.EqualValues(t, 50000, c.GasSchedule.LatestGasSchedule()[common.BuiltInCost][core.BuiltInFunctionESDTLocalBurn])

	owner := []byte("12345678901234567890123456789010")
	observer := []byte("12345678901234567890123456789012")
	require.Equal(t, coord.SelfId(), coord.ComputeId(owner))
	require.Equal(t, coord.SelfId(), coord.ComputeId(observer))
	require.False(t, core.IsSmartContractAddress(owner))
	require.False(t, core.IsSmartContractAddress(observer))
	token := []byte("ORDINARY-abcdef")
	const startingEGLD = int64(100000000)
	const observerSupply = int64(70)
	utils.CreateAccountWithESDTBalanceAndRoles(t, c.Accounts, owner, big.NewInt(startingEGLD), token, 0, big.NewInt(100),
		[][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)})
	utils.CreateAccountWithESDTBalance(t, c.Accounts, observer, big.NewInt(startingEGLD), token, 0, big.NewInt(observerSupply), uint32(core.Fungible))
	c.CreateBlockStarted()

	const intrinsic uint64 = 50000
	const headroom uint64 = 10000
	const price uint64 = 10
	expectedPayer := big.NewInt(startingEGLD)
	expectedFees := new(big.Int)
	for _, step := range []struct {
		name                                string
		build                               func(uint64, []byte, []byte, []byte, *big.Int, uint64, uint64) *transaction.Transaction
		nonce                               uint64
		amount, holderBalance, totalBalance int64
	}{
		{"mint", utils.CreateESDTLocalMintTx, 0, 100, 200, 270},
		{"burn", utils.CreateESDTLocalBurnTx, 1, 40, 160, 230},
	} {
		t.Run(step.name, func(t *testing.T) {
			c.CleanIntermediateTransactions(t)
			tx := step.build(step.nonce, owner, owner, token, big.NewInt(step.amount), price, 0)
			tx.ChainID, tx.Version = integrationTests.ChainID, core.InitialVersionOfTransaction
			base := uint64(1 + len(tx.Data))
			tx.GasLimit = base + intrinsic + headroom
			require.Equal(t, base, c.EconomicsData.ComputeGasLimit(tx))
			fee := new(big.Int).SetUint64((base + intrinsic) * price)
			refund := new(big.Int).SetUint64(headroom * price)
			beforeFee := new(big.Int).Set(c.TxFeeHandler.GetAccumulatedFees())

			code, err := c.TxProcessor.ProcessTransaction(tx)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			charged := new(big.Int).Sub(c.TxFeeHandler.GetAccumulatedFees(), beforeFee)
			require.Equal(t, fee, charged)
			observedIntrinsic := charged.Uint64()/price - base
			require.Equal(t, intrinsic, observedIntrinsic)
			expectedFees.Add(expectedFees, fee)
			expectedPayer.Sub(expectedPayer, fee)
			require.Equal(t, expectedFees, c.TxFeeHandler.GetAccumulatedFees())

			// Actual native refund result stays in the same shard and returns
			// exactly the unspent provision to the original payer, once.
			results := c.GetIntermediateTransactions(t)
			require.Len(t, results, 1)
			actual, ok := results[0].(*smartContractResult.SmartContractResult)
			require.True(t, ok)
			require.Equal(t, owner, actual.SndAddr)
			require.Equal(t, owner, actual.RcvAddr)
			require.Equal(t, refund, actual.Value)
			require.Zero(t, actual.GasLimit)
			require.Equal(t, price, actual.GasPrice)
			require.Equal(t, nativeVM.DirectCall, actual.CallType)
			require.Equal(t, step.nonce+1, actual.Nonce)
			raw, err := c.Marshalizer.Marshal(tx)
			require.NoError(t, err)
			hash := testdb.TestHasher.Compute(string(raw))
			require.Equal(t, hash, actual.OriginalTxHash)
			require.Equal(t, hash, actual.PrevTxHash)

			// The account values, nonce and total fixture token supply are
			// independently checked before and after native persisted reopen.
			check := func() {
				require.Equal(t, expectedPayer, qualNativeGuardianAccount(t, c, owner).GetBalance())
				require.Equal(t, step.nonce+1, qualNativeGuardianAccount(t, c, owner).GetNonce())
				require.Equal(t, big.NewInt(startingEGLD), qualNativeGuardianAccount(t, c, observer).GetBalance())
				require.Zero(t, qualNativeGuardianAccount(t, c, observer).GetNonce())
				utils.CheckESDTBalance(t, c, owner, token, big.NewInt(step.holderBalance))
				utils.CheckESDTBalance(t, c, observer, token, big.NewInt(observerSupply))
				a, e := c.BlockchainHook.GetESDTToken(owner, token, 0)
				require.NoError(t, e)
				b, e := c.BlockchainHook.GetESDTToken(observer, token, 0)
				require.NoError(t, e)
				require.Equal(t, big.NewInt(step.totalBalance), new(big.Int).Add(a.Value, b.Value))
			}
			check()
			root, err := c.Accounts.Commit()
			require.NoError(t, err)
			require.NoError(t, c.Accounts.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			check()
			t.Logf("ordinary %s: base=%d intrinsic=%d provided=%d fee=%s refund=%s total fixture units=%d", step.name, base, observedIntrinsic, tx.GasLimit, charged, actual.Value, step.totalBalance)
		})
	}
}
