package processorV2

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	chainMocks "github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Local component qualification only. An ordinary direct transaction and a
// finite synthetic VM gas remainder exercise the existing debit, refund,
// native accumulator and DRWA accounting observation interfaces. Neither a
// funded DRWA booking nor any authenticated/protected lease is supplied.
func TestQualR22SP222NativeDirectProducerAccounting(t *testing.T) {
	for _, epoch := range []uint32{12, 13} {
		for _, local := range []bool{true, false} {
			for _, refunded := range []bool{true, false} {
				t.Run(fmt.Sprintf("epoch-%d/local-%t/refund-%t", epoch, local, refunded), func(t *testing.T) {
					r22NativeDirectProducerAccounting(t, epoch, local, refunded)
				})
			}
		}
	}
}

func r22NativeDirectProducerAccounting(t *testing.T, epoch uint32, local, refunded bool) {
	t.Helper()
	payer, receiver := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	payerShard := uint32(0)
	if !local {
		payer[31] = 3
		payerShard = 1
	}
	destinationShards, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	originShards, err := sharding.NewMultiShardCoordinator(2, payerShard)
	require.NoError(t, err)
	require.Equal(t, payerShard, destinationShards.ComputeId(payer))
	require.Equal(t, uint32(0), destinationShards.ComputeId(receiver))

	cfg := testscommon.GetEconomicsConfig()
	cfg.FeeSettings.BlockCapacityOverestimationFactor = 100
	cfg.FeeSettings.PercentDecreaseLimitsStep = 10
	for i := range cfg.RewardsSettings.RewardsConfigByEpoch {
		r := &cfg.RewardsSettings.RewardsConfigByEpoch[i]
		r.ProtocolSustainabilityAddress = hex.EncodeToString(receiver)
		r.EcosystemGrowthAddress = hex.EncodeToString(receiver)
		r.GrowthDividendAddress = hex.EncodeToString(receiver)
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag)
	flags.GetCurrentEpochCalled = func() uint32 { return epoch }
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, e uint32) bool {
		return flag == common.PenalizedTooMuchGasFlag || (flag == common.GasPriceModifierFlag && e >= 13)
	}
	feesFor := func(shards sharding.Coordinator) process.FeeHandler {
		t.Helper()
		fees, e := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
			Economics: &cfg, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
			ChainParamsHandler: &chainMocks.ChainParametersHolderMock{}, EpochNotifier: &epochNotifier.EpochNotifierStub{},
			EnableEpochsHandler: flags, PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards,
		})
		require.NoError(t, e)
		return fees
	}
	// Both processors retain their native account and tariff owners. Only
	// their non-accounting collaborators are test stubs.
	newProcessor := func(db state.AccountsAdapter, shards sharding.Coordinator) (*scProcessor, func() []data.TransactionHandler, func() bool, func() uint64) {
		t.Helper()
		args := createMockSmartContractProcessorArguments()
		args.AccountsDB, args.ShardCoordinator, args.EnableEpochsHandler = db, shards, flags
		args.Hasher, args.Marshalizer = blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
		args.EconomicsFee = feesFor(shards)
		args.TxFeeHandler = postprocess.NewFeeAccumulator()
		var forwarded []data.TransactionHandler
		var completed bool
		var refundGas uint64
		args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
			forwarded = append(forwarded, txs...)
			return nil
		}}
		args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func(_ []byte, _ data.TransactionHandler, logs []*vmcommon.LogEntry) error {
			for _, entry := range logs {
				if bytes.Equal(entry.Identifier, []byte(completedTxEvent)) {
					completed = true
				}
			}
			return nil
		}}
		args.GasHandler = &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, _ []byte) { refundGas = gas }}
		sc, e := NewSmartContractProcessorV2(args)
		require.NoError(t, e)
		return sc, func() []data.TransactionHandler { return forwarded }, func() bool { return completed }, func() uint64 { return refundGas }
	}

	destinationDB := qualPartialsR01Accounts(t)
	originDB := destinationDB
	if !local {
		originDB = qualPartialsR01Accounts(t)
	}
	initial := new(big.Int).Exp(big.NewInt(10), big.NewInt(20), nil)
	seed := func(db state.AccountsAdapter, address []byte) {
		t.Helper()
		a, e := db.LoadAccount(address)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(initial))
		require.NoError(t, db.SaveAccount(a))
		_, e = db.Commit()
		require.NoError(t, e)
	}
	seed(originDB, payer)
	seed(destinationDB, receiver)
	origin, _, _, _ := newProcessor(originDB, originShards)
	destination, forwarded, completed, seenRefund := newProcessor(destinationDB, destinationShards)
	tx := &transaction.Transaction{SndAddr: payer, RcvAddr: receiver, GasLimit: 300000, GasPrice: 1000000000, Value: big.NewInt(0), Data: []byte("ordinary")}
	hash, err := core.CalculateHash(destination.marshalizer, destination.hasher, tx)
	require.NoError(t, err)
	originRoot, err := originDB.RootHash()
	require.NoError(t, err)
	destinationRoot, err := destinationDB.RootHash()
	require.NoError(t, err)
	originJournal, destinationJournal := originDB.JournalLen(), destinationDB.JournalLen()
	require.Zero(t, originJournal)
	require.Zero(t, destinationJournal)
	balance := func(db state.AccountsAdapter, address []byte) *big.Int {
		t.Helper()
		a, e := db.GetExistingAccount(address)
		require.NoError(t, e)
		return new(big.Int).Set(a.(state.UserAccountHandler).GetBalance())
	}
	payerAccount, err := originDB.GetExistingAccount(payer)
	require.NoError(t, err)
	feePayer, err := origin.getFeePayer(tx, payerAccount.(state.UserAccountHandler), nil)
	require.NoError(t, err)
	require.Equal(t, payer, feePayer.AddressBytes())
	require.Zero(t, feePayer.GetNonce())
	nominal := tx.GasPrice
	if epoch >= 13 {
		nominal = uint64(float64(tx.GasPrice) * cfg.FeeSettings.GasPriceModifier)
	}
	move := origin.economicsFee.ComputeGasLimit(tx)
	require.Less(t, move, tx.GasLimit)
	moveFee := core.SafeMul(tx.GasPrice, move)
	processing := tx.GasLimit - move
	provision := new(big.Int).Add(moveFee, core.SafeMul(nominal, processing))
	require.Equal(t, provision, origin.economicsFee.ComputeTxFee(tx))
	require.NoError(t, origin.processSCPayment(tx, payerAccount.(state.UserAccountHandler), nil))
	postDebit := balance(originDB, payer)
	require.Equal(t, new(big.Int).Sub(initial, provision), postDebit)
	debited, err := originDB.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Equal(t, uint64(1), debited.GetNonce())

	remaining := uint64(0)
	if refunded {
		remaining = processing / 3
	}
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining}
	extraSCRs, senderSCR, relayerSCR, err := destination.createSCRForSenderAndRelayerAndRefundGas(&outputDataFromCall{
		vmInput: &vmcommon.VMInput{CallType: vmData.DirectCall}, vmOutput: output, tx: tx, txHash: hash,
	})
	require.NoError(t, err)
	require.Empty(t, extraSCRs)
	require.Nil(t, relayerSCR)
	wantRefund := core.SafeMul(nominal, remaining)
	require.Equal(t, wantRefund, senderSCR.Value)
	require.Equal(t, payer, senderSCR.RcvAddr)
	require.Equal(t, hash, senderSCR.OriginalTxHash)
	require.Equal(t, hash, senderSCR.PrevTxHash)

	// Independently derive the sole direct-return SCR from the original
	// transaction, expected refund and successful native result.
	wantSCR := &smartContractResult.SmartContractResult{
		Nonce: tx.Nonce + 1, Value: wantRefund, RcvAddr: payer, SndAddr: receiver,
		OriginalTxHash: hash, PrevTxHash: hash, GasPrice: tx.GasPrice,
		CallType: vmData.DirectCall, Data: []byte("@6f6b"),
	}
	wantSCRBytes, err := destination.marshalizer.Marshal(wantSCR)
	require.NoError(t, err)
	senderSCRBytes, err := destination.marshalizer.Marshal(senderSCR)
	require.NoError(t, err)
	require.Equal(t, wantSCRBytes, senderSCRBytes)
	if local {
		beforeReadback, e := destinationDB.RootHash()
		require.NoError(t, e)
		readbackJournal := destinationDB.JournalLen()
		require.NoError(t, destination.verifyNativeLocalRefund(tx, hash, output, []data.TransactionHandler{senderSCR}, postDebit))
		afterReadback, e := destinationDB.RootHash()
		require.NoError(t, e)
		require.Equal(t, beforeReadback, afterReadback)
		require.Equal(t, readbackJournal, destinationDB.JournalLen())
	}
	code, err := destination.finishSCExecution([]data.TransactionHandler{senderSCR}, hash, tx, output, 0)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	// A positive refund retains exactly the one sender SCR, including
	// local delivery. A zero-value success is informative and is removed.
	// Capture the actual forwarder roster once and pass it to accounting.
	actualResults := forwarded()
	if refunded {
		require.Len(t, actualResults, 1)
		actualSCR, ok := actualResults[0].(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		require.NotNil(t, actualSCR)
		actualBytes, e := destination.marshalizer.Marshal(actualSCR)
		require.NoError(t, e)
		require.Equal(t, wantSCRBytes, actualBytes)
	} else {
		require.Empty(t, actualResults)
	}
	actualFee := destination.txFeeHandler.GetAccumulatedFees()
	wantFee := core.SafeMul(nominal, processing-remaining)
	chargedGas := processing - remaining
	if local {
		wantFee.Add(wantFee, moveFee)
		chargedGas += move
	}
	require.Equal(t, wantFee, actualFee)
	require.Equal(t, remaining, seenRefund())

	before, err := destinationDB.RootHash()
	require.NoError(t, err)
	beforeJournal := destinationDB.JournalLen()
	a, err := destination.drwaNativeSuccessAccounting(tx, hash, output, actualResults, actualFee, completed())
	require.NoError(t, err)
	require.Equal(t, hash, a.OriginalHash)
	require.Equal(t, chargedGas, a.ChargedGas)
	require.Equal(t, remaining, a.RefundGas)
	require.Equal(t, wantFee, a.FeeAtomic)
	require.Equal(t, wantRefund, a.RefundAtomic)
	require.False(t, a.Refused)
	require.Equal(t, local || !refunded, completed())
	require.Equal(t, completed(), a.NativeCompleted)
	if refunded {
		require.Equal(t, payer, a.RefundBeneficiary)
		require.Equal(t, local, a.LocalRefund)
		if local {
			require.Empty(t, a.RefundSCRHash)
		} else {
			scrHash, e := core.CalculateHash(destination.marshalizer, destination.hasher, senderSCR)
			require.NoError(t, e)
			require.Equal(t, scrHash, a.RefundSCRHash)
		}
	} else {
		require.Empty(t, a.RefundBeneficiary)
		require.Empty(t, a.RefundSCRHash)
		require.False(t, a.LocalRefund)
	}
	after, err := destinationDB.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, beforeJournal, destinationDB.JournalLen())
	require.Equal(t, initial, balance(destinationDB, receiver))

	// For a remote payer, the native destination lawfully emits rather
	// than credits the refund, and the origin's base fee is separate.
	// No receiving credit or funded protected route is asserted.
	total := new(big.Int).Add(actualFee, wantRefund)
	if local {
		require.Equal(t, new(big.Int).Sub(initial, actualFee), balance(originDB, payer))
	} else {
		total.Add(total, moveFee)
		require.Equal(t, new(big.Int).Sub(initial, provision), balance(originDB, payer))
		_, e := destinationDB.GetExistingAccount(payer)
		require.ErrorIs(t, e, state.ErrAccNotFound)
	}
	require.Equal(t, provision, total)

	// Native owners have separate rollback APIs; their local snapshots
	// restore exactly, not a claim of whole-block coupled atomicity.
	destination.txFeeHandler.RevertFees([][]byte{hash})
	require.Zero(t, destination.txFeeHandler.GetAccumulatedFees().Sign())
	require.Zero(t, destination.txFeeHandler.GetDeveloperFees().Sign())
	require.NoError(t, originDB.RevertToSnapshot(originJournal))
	if !local {
		require.NoError(t, destinationDB.RevertToSnapshot(destinationJournal))
	}
	afterOrigin, err := originDB.RootHash()
	require.NoError(t, err)
	require.Equal(t, originRoot, afterOrigin)
	afterDestination, err := destinationDB.RootHash()
	require.NoError(t, err)
	require.Equal(t, destinationRoot, afterDestination)
	require.Equal(t, initial, balance(originDB, payer))
	restored, err := originDB.GetExistingAccount(payer)
	require.NoError(t, err)
	require.Zero(t, restored.GetNonce())
	require.Equal(t, originJournal, originDB.JournalLen())
	require.Equal(t, destinationJournal, destinationDB.JournalLen())
}
