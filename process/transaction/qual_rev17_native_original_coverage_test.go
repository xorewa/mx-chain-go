package transaction_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	it "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/vmcommonMocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// An unavailable terminal owner observes only the native dispatch handoff.
// It never parses an application payload, supplies a holder proof, or
// allows a protected state effect.
type rev17UnavailableHolderDecisionSelector struct {
	*testscommon.SCProcessorMock
	selected int
}

func (s *rev17UnavailableHolderDecisionSelector) SelectDRWAHolderDecisionOriginal(tx *nativeTx.Transaction) bool {
	if tx == nil || !bytes.Equal(tx.Data, []byte(drwa.NativeHolderEligibilityFunction)) {
		return false
	}
	s.selected++
	return true
}

type rev17UnavailableHolderDecisionOwner struct {
	*rev17UnavailableHolderDecisionSelector
	calls int
	auth  *transaction.LeaseOriginalAuthentication
}

func (s *rev17UnavailableHolderDecisionOwner) ExecuteDRWAHolderDecisionOriginal(_ *nativeTx.Transaction,
	_, _ state.UserAccountHandler, auth *transaction.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	s.calls++
	s.auth = auth
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

// Real original transaction processor, local native accounts, signature
// providers and type handler. The reserved entry is recognized solely for
// availability testing; no application certificate or positive owner is
// attached, and no fee, nonce or journal effect follows a refused handoff.
func TestQualRev17NativeHolderDecisionOriginalAvailability(t *testing.T) {
	w := qualSP223HNew(t)
	coord, err := sharding.NewMultiShardCoordinator(1, 0)
	require.NoError(t, err)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	w.source.Coordinator, w.source.EnableEpochsHandler = coord, flags
	store := it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	account, err := store.LoadAccount(w.sender)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
	require.NoError(t, store.SaveAccount(account))
	root, err := store.Commit()
	require.NoError(t, err)

	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add(drwa.NativeHolderEligibilityFunction, &vmcommonMocks.BuiltInFunctionExecutableStub{}))
	parseESDT, err := parsers.NewESDTTransferParser(w.source.ProtoMarshalizer)
	require.NoError(t, err)
	types, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: w.source.Converter, ShardCoordinator: coord, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parseESDT, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	notifier := forking.NewGenericEpochNotifier()
	guarded, err := guardian.NewGuardedAccount(w.source.ProtoMarshalizer, notifier, 2)
	require.NoError(t, err)
	args := createArgsForTxProcessor()
	args.GuardianChecker = guarded
	args.Accounts, args.ShardCoordinator, args.TxTypeHandler = store, coord, types
	args.Marshalizer, args.SignMarshalizer, args.Hasher = w.source.ProtoMarshalizer, w.source.SignMarshalizer, w.source.Hasher
	args.PubkeyConv, args.TxVersionChecker, args.EnableEpochsHandler = w.source.Converter, w.source.VersionChecker, flags
	fee := feeHandlerMock()
	fee.ComputeTxFeeCalled = func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }
	args.EconomicsFee = fee
	tx := w.signed(w.sender, drwa.NativeHolderEligibilityFunction, func(tx *nativeTx.Transaction) {
		tx.GasPrice, tx.GasLimit = 1, 100
	})
	selector := &rev17UnavailableHolderDecisionSelector{SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("unavailable selected original must not fall through")
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}}
	args.ScProcessor = selector
	processor, err := transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err := processor.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 1, selector.selected)

	owner := &rev17UnavailableHolderDecisionOwner{rev17UnavailableHolderDecisionSelector: selector}
	args.ScProcessor = owner
	processor, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err = processor.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.Zero(t, owner.calls)

	w.source.FeeHandler = fee
	args.DRWAOriginalSource = &w.source
	processor, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err = processor.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 3, selector.selected)
	require.Equal(t, 1, owner.calls)
	require.NotNil(t, owner.auth)
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	require.Equal(t, hash, owner.auth.Hash())
	require.False(t, owner.auth.Guarded())
	require.False(t, owner.auth.Relayed())
	source := owner.auth.NativeSourceAuthorization()
	require.NotNil(t, source)
	require.True(t, source.MatchesOriginal(tx, coord.SelfId()))
	facts := source.Snapshot()
	require.Equal(t, w.sender, facts.Sender)
	require.Equal(t, w.sender, facts.FeePayer)
	require.Equal(t, hash, facts.OriginalHash)

	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
	account, err = store.GetExistingAccount(w.sender)
	require.NoError(t, err)
	require.Zero(t, account.(state.UserAccountHandler).GetNonce())
	require.Equal(t, big.NewInt(100), account.(state.UserAccountHandler).GetBalance())

	// An invalid synthetic original must be refused by native authentication
	// without calling the holder-decision executor or changing account state.
	bad := *tx
	bad.Signature = bytes.Clone(tx.Signature)
	bad.Signature[0] ^= 1
	code, err = processor.ProcessTransaction(&bad)
	require.Equal(t, vmcommon.UserError, code)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.Equal(t, 1, owner.calls)
	after, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())

	// A genuinely guarded synthetic sender still cannot use this
	// holder-decision original. Install only the ordinary native guardian.
	guardianKey, guardianAddr := w.other()
	require.NoError(t, guarded.SetGuardian(account.(vmcommon.UserAccountHandler), guardianAddr, nil, []byte("test-fixture")))
	notifier.CheckEpoch(&block.Header{Epoch: 2})
	active, err := guarded.GetActiveGuardian(account.(vmcommon.UserAccountHandler))
	require.NoError(t, err)
	require.Equal(t, guardianAddr, active)
	account.(state.UserAccountHandler).SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
	require.NoError(t, store.SaveAccount(account))
	root, err = store.Commit()
	require.NoError(t, err)
	guardedTx := w.signed(w.sender, drwa.NativeHolderEligibilityFunction, func(tx *nativeTx.Transaction) {
		tx.GasPrice, tx.GasLimit = 1, 100
		tx.Version, tx.Options = core.InitialVersionOfTransaction+1, nativeTx.MaskGuardedTransaction
		tx.GuardianAddr = guardianAddr
	})
	guardedTx.GuardianSignature = w.sign(guardianKey, guardedTx)
	code, err = processor.ProcessTransaction(guardedTx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 1, owner.calls)
	after, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
	account, err = store.GetExistingAccount(w.sender)
	require.NoError(t, err)
	require.Zero(t, account.(state.UserAccountHandler).GetNonce())
	require.Equal(t, big.NewInt(100), account.(state.UserAccountHandler).GetBalance())
}
