package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	converterfactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	nodeerrors "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This measures only the actual native payer, gas and fee-accumulator
// components using an ordinary zero-value synthetic payment and the shipped
// economics configuration. The output is a component fixture, not a VM run.
// No holder tariff, protected funds, authority, carrier record or final
// distribution to a protocol payee is inferred from these observations.
func TestQualR50C6NativeFeeOwnerMeasurement(t *testing.T) {
	cfg, err := common.LoadMainConfig("../../../cmd/node/config/config.toml")
	require.NoError(t, err)
	economy, err := common.LoadEconomicsConfig("../../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	converter, err := converterfactory.NewPubkeyConverter(cfg.AddressPubkeyConverter)
	require.NoError(t, err)
	params, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParameters:         cfg.GeneralSettings.ChainParametersByEpoch,
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.GasPriceModifierFlag, common.PenalizedTooMuchGasFlag, common.SCDeployFlag)
	shards, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: economy, ChainParamsHandler: params, EpochNotifier: epochs,
		EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(cfg.GeneralSettings.MinTransactionVersion),
		PubkeyConverter: converter, ShardCoordinator: shards,
	})
	require.NoError(t, err)
	payer, recipient := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	tx := &transaction.Transaction{SndAddr: payer, RcvAddr: recipient, Value: new(big.Int), GasPrice: owner.MinGasPrice()}
	tx.GasLimit = owner.ComputeGasLimit(tx)
	require.Positive(t, tx.GasLimit)
	charge := owner.ComputeTxFee(tx)
	require.Positive(t, charge.Sign())
	require.Equal(t, owner.ComputeMoveBalanceFee(tx), charge)

	var baseline drwa.NativeResourceAccounting
	for iteration := 0; iteration < 3; iteration++ {
		db := qualPartialsR01Accounts(t)
		gas, err := preprocess.NewGasComputation(owner, &testscommon.TxTypeHandlerMock{}, flags)
		require.NoError(t, err)
		fees := postprocess.NewFeeAccumulator()
		args := createMockSmartContractProcessorArguments()
		args.AccountsDB, args.EconomicsFee, args.ShardCoordinator = db, owner, shards
		args.EnableEpochsHandler, args.GasHandler, args.TxFeeHandler = flags, gas, fees
		args.Marshalizer, args.Hasher = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
		sc, err := NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		pricing, err := drwa.NewGasScheduleCarrierPricing(args.GasSchedule)
		require.NoError(t, err)
		read := func() drwa.NativeResourceAccounting {
			o, e := pricing.ObserveNativeResourceAccounting(gas, fees)
			require.NoError(t, e)
			return o
		}
		account, err := db.LoadAccount(payer)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		// Short by exactly one native atomic unit; this is a boundary
		// derived from the actual fee, not a proposed minimum reserve.
		require.NoError(t, user.AddToBalance(new(big.Int).Sub(charge, big.NewInt(1))))
		require.NoError(t, db.SaveAccount(user))
		root, err := db.Commit()
		require.NoError(t, err)
		before := read()
		account, err = db.GetExistingAccount(payer)
		require.NoError(t, err)
		user = account.(state.UserAccountHandler)
		require.ErrorIs(t, sc.processSCPayment(tx, user, nil), nodeerrors.ErrInsufficientFunds)
		afterRoot, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, afterRoot)
		require.Zero(t, db.JournalLen())
		require.Equal(t, before, read())
		// Reload the committed account; the unsaved failed nonce is not
		// a change to the native store or proof of a fee debit.
		account, err = db.GetExistingAccount(payer)
		require.NoError(t, err)
		user = account.(state.UserAccountHandler)
		require.Zero(t, user.GetNonce())
		require.NoError(t, user.AddToBalance(big.NewInt(1)))
		require.NoError(t, db.SaveAccount(user))
		_, err = db.Commit()
		require.NoError(t, err)
		account, err = db.GetExistingAccount(payer)
		require.NoError(t, err)
		user = account.(state.UserAccountHandler)
		require.NoError(t, sc.processSCPayment(tx, user, nil))
		require.NoError(t, sc.saveAccounts(user, nil))
		account, err = db.GetExistingAccount(payer)
		require.NoError(t, err)
		require.Zero(t, account.(state.UserAccountHandler).GetBalance().Sign())
		require.Equal(t, uint64(1), account.(state.UserAccountHandler).GetNonce())
		require.Equal(t, before, read(), "debit alone has no recorded terminal fee")
		hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
		require.NoError(t, err)
		src, dst, err := gas.ComputeGasProvidedByTx(shards.SelfId(), shards.SelfId(), tx)
		require.NoError(t, err)
		require.Equal(t, tx.GasLimit, src)
		require.Equal(t, src, dst)
		gas.SetGasProvided(src, hash)
		require.Equal(t, src, read().Provided)
		require.Zero(t, read().AccumulatedFees.Sign(), "gas accounting is not money")
		code, err := sc.finishSCExecution(nil, hash, tx, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, 0)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		got := read()
		require.Equal(t, charge, got.AccumulatedFees)
		require.Zero(t, got.DeveloperFees.Sign())
		require.Equal(t, tx.GasLimit, got.Provided)
		require.Zero(t, got.Refunded)
		if iteration == 0 {
			baseline = got
		} else {
			require.Equal(t, baseline, got)
		}
		t.Logf("C6 ordinary component iteration=%d gas=%d fee_atomic=%s developer=%s payer_debit=%s schedule=%x", iteration+1, got.Provided, got.AccumulatedFees, got.DeveloperFees, charge, got.ScheduleSHA256)
	}
}
