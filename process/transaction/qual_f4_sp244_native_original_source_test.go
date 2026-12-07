package transaction_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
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

// The production shard constructor receives the node's own native interception
// source. A dependency that is unavailable or belongs to another processor
// must not be accepted for regulated originals. No route or holder admission
// is inferred from a valid provider binding.
func TestQualF4SP244NativeOriginalSourceConstruction(t *testing.T) {
	w := qualSP223HNew(t)
	coordinator, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	w.source.Coordinator = coordinator
	args := createArgsForTxProcessor()
	args.Marshalizer = w.source.ProtoMarshalizer
	args.SignMarshalizer = w.source.SignMarshalizer
	args.Hasher = w.source.Hasher
	args.PubkeyConv = w.source.Converter
	args.TxVersionChecker = w.source.VersionChecker
	args.ShardCoordinator = w.source.Coordinator
	args.EconomicsFee = w.source.FeeHandler
	args.EnableEpochsHandler = w.source.EnableEpochsHandler
	args.DRWAOriginalSource = &w.source

	p, err := transaction.NewTxProcessor(args)
	require.NoError(t, err)
	require.NotNil(t, p)

	unavailable := w.source
	unavailable.Signer = nil
	args.DRWAOriginalSource = &unavailable
	p, err = transaction.NewTxProcessor(args)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.Nil(t, p)

	other := w.source
	other.Coordinator, err = sharding.NewMultiShardCoordinator(3, 1)
	require.NoError(t, err)
	args.DRWAOriginalSource = &other
	p, err = transaction.NewTxProcessor(args)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.Nil(t, p)

	args.DRWAOriginalSource = nil // unchanged non-DRWA construction
	p, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	require.NotNil(t, p)
}

// The selector is only a boundary dependency for these absence controls;
// it neither proves a regulated holder nor authorizes an effect.
type qualF4UnavailableOriginalConsumer struct {
	*testscommon.SCProcessorMock
	selected int
}

func (s *qualF4UnavailableOriginalConsumer) SelectDRWADirectHolderOriginal(*nativeTx.Transaction) bool {
	s.selected++
	return true
}

type qualF4UnavailableOriginalProvider struct {
	*qualF4UnavailableOriginalConsumer
	executed int
	auth     *transaction.LeaseOriginalAuthentication
}

func (s *qualF4UnavailableOriginalProvider) ExecuteDRWADirectHolderOriginal(_ *nativeTx.Transaction, _ state.UserAccountHandler,
	_ state.UserAccountHandler, auth *transaction.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	s.executed++
	s.auth = auth
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

func TestQualF4SP244SelectedNativeOriginalMissingOwnerRefusesWithoutFallback(t *testing.T) {
	w := qualSP223HNew(t)
	_, recipient := w.other()
	guardianKey, guardianAddr := w.other()
	relayerKey, relayerAddr := w.other()
	coord, err := sharding.NewMultiShardCoordinator(1, 0)
	require.NoError(t, err)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	w.source.Coordinator, w.source.EnableEpochsHandler = coord, flags
	store := it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	for _, addr := range [][]byte{w.sender, recipient, relayerAddr} {
		account, e := store.LoadAccount(addr)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
		require.NoError(t, store.SaveAccount(account))
	}
	root, err := store.Commit()
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add(core.BuiltInFunctionESDTTransfer, &vmcommonMocks.BuiltInFunctionExecutableStub{}))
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
	tx := w.signed(recipient, "ESDTTransfer@544f4b454e2d616263646566@01", func(tx *nativeTx.Transaction) {
		tx.GasPrice, tx.GasLimit = 1, 100
	})

	missingConsumer := &qualF4UnavailableOriginalConsumer{SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("selected original must not fall through to a different execution owner")
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}}
	args.ScProcessor = missingConsumer
	p, err := transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err := p.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 1, missingConsumer.selected)

	missingProvider := &qualF4UnavailableOriginalProvider{qualF4UnavailableOriginalConsumer: missingConsumer}
	args.ScProcessor = missingProvider
	p, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err = p.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalSourceIncomplete)
	require.Equal(t, 2, missingConsumer.selected)
	require.Zero(t, missingProvider.executed)

	// An installed native authentication source can reach the consumer, but
	// its refusal still permits neither fallback nor a state effect. The
	// observation is about this signed original, not a holder proof.
	w.source.FeeHandler = fee
	args.DRWAOriginalSource = &w.source
	p, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, err = p.ProcessTransaction(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 3, missingConsumer.selected)
	require.Equal(t, 1, missingProvider.executed)
	require.NotNil(t, missingProvider.auth)
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	require.Equal(t, hash, missingProvider.auth.Hash())
	require.False(t, missingProvider.auth.Guarded())
	require.False(t, missingProvider.auth.Relayed())
	require.False(t, missingProvider.auth.LeaseBound())
	// Generic signature authentication is not a local source-account
	// observation. Only the actual original transaction owner supplies it.
	generic, err := transaction.AuthenticateLeaseOriginal(w.source, tx)
	require.NoError(t, err)
	require.Nil(t, generic.NativeSourceAuthorization())
	require.False(t, generic.NativeSourceAuthorization().MatchesOriginal(tx, coord.SelfId()))
	require.Equal(t, transaction.NativeOriginalSourceFacts{}, generic.NativeSourceAuthorization().Snapshot())
	nativeSource := missingProvider.auth.NativeSourceAuthorization()
	require.NotNil(t, nativeSource)
	require.True(t, nativeSource.MatchesOriginal(tx, coord.SelfId()))
	facts := nativeSource.Snapshot()
	require.Equal(t, hash, facts.OriginalHash)
	require.Equal(t, w.sender, facts.Sender)
	require.Equal(t, w.sender, facts.FeePayer)
	require.Empty(t, facts.Guardian)
	require.Empty(t, facts.Relayer)
	require.False(t, facts.Guarded)
	require.False(t, facts.Relayed)
	require.Equal(t, coord.SelfId(), facts.SourceShard)
	facts.Sender[0] ^= 1 // detached observation, not original transaction or state
	require.Equal(t, w.sender, nativeSource.Snapshot().Sender)

	current, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, current)
	require.Zero(t, store.JournalLen())
	for _, addr := range [][]byte{w.sender, recipient} {
		account, e := store.GetExistingAccount(addr)
		require.NoError(t, e)
		user := account.(state.UserAccountHandler)
		require.Zero(t, user.GetNonce())
		require.Equal(t, big.NewInt(100), user.GetBalance())
	}

	// The same native processor must fail closed on an invalid synthetic
	// signature, before the unavailable holder owner is even consulted.
	invalidSignature := *tx
	invalidSignature.Signature = append([]byte(nil), tx.Signature...)
	invalidSignature.Signature[0] ^= 1
	code, err = p.ProcessTransaction(&invalidSignature)
	require.Equal(t, vmcommon.UserError, code)
	require.ErrorIs(t, err, transaction.ErrLeaseOriginalNotAuthenticated)
	require.Equal(t, 1, missingProvider.executed)
	require.Equal(t, nativeSource.Snapshot(), missingProvider.auth.NativeSourceAuthorization().Snapshot())
	current, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, current)
	require.Zero(t, store.JournalLen())

	// A genuine native guarded sender and distinct unguarded relay now
	// exercise the same installed source caller. This checks the positive
	// native classification handoff; the holder effect remains unavailable.
	sender, err := store.GetExistingAccount(w.sender)
	require.NoError(t, err)
	require.NoError(t, guarded.SetGuardian(sender.(vmcommon.UserAccountHandler), guardianAddr, nil, []byte("fixture-service")))
	notifier.CheckEpoch(&block.Header{Epoch: 2})
	active, err := guarded.GetActiveGuardian(sender.(vmcommon.UserAccountHandler))
	require.NoError(t, err)
	require.Equal(t, guardianAddr, active)
	sender.(state.UserAccountHandler).SetCodeMetadata((&vmcommon.CodeMetadata{Guarded: true}).ToBytes())
	require.NoError(t, store.SaveAccount(sender))
	root, err = store.Commit()
	require.NoError(t, err)
	relayed := w.signed(recipient, "ESDTTransfer@544f4b454e2d616263646566@01", func(tx *nativeTx.Transaction) {
		tx.GasPrice, tx.GasLimit = 1, 100
		tx.Version, tx.Options = core.InitialVersionOfTransaction+1, nativeTx.MaskGuardedTransaction
		tx.GuardianAddr, tx.RelayerAddr = guardianAddr, relayerAddr
	})
	relayed.GuardianSignature = w.sign(guardianKey, relayed)
	relayed.RelayerSignature = w.sign(relayerKey, relayed)
	code, err = p.ProcessTransaction(relayed)
	require.Equal(t, vmcommon.ExecutionFailed, code, "native guarded relay: %v", err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 2, missingProvider.executed)
	nativeSource = missingProvider.auth.NativeSourceAuthorization()
	require.NotNil(t, nativeSource)
	require.True(t, nativeSource.MatchesOriginal(relayed, coord.SelfId()))
	facts = nativeSource.Snapshot()
	hash, err = core.CalculateHash(args.Marshalizer, args.Hasher, relayed)
	require.NoError(t, err)
	require.Equal(t, hash, facts.OriginalHash)
	require.Equal(t, w.sender, facts.Sender)
	require.Equal(t, guardianAddr, facts.Guardian)
	require.Equal(t, relayerAddr, facts.Relayer)
	require.Equal(t, relayerAddr, facts.FeePayer)
	require.True(t, facts.Guarded)
	require.True(t, facts.Relayed)
	require.Equal(t, coord.SelfId(), facts.SourceShard)
	current, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, current)
	require.Zero(t, store.JournalLen())
	for _, addr := range [][]byte{w.sender, recipient, relayerAddr} {
		account, e := store.GetExistingAccount(addr)
		require.NoError(t, e)
		user := account.(state.UserAccountHandler)
		require.Zero(t, user.GetNonce())
		require.Equal(t, big.NewInt(100), user.GetBalance())
	}
}

// A destination-only original is not a new source transaction. The native
// shard owner must never reinterpret its source guardian/epoch/fee locally
// or call the existing source executor in place of a missing destination
// evidence owner. Both inputs below are ordinary valid signed originals;
// the test consumer supplies no source proof or admission.
func TestQualF4SP244DestinationOriginalNeedsItsOwningEvidenceConsumer(t *testing.T) {
	w := qualSP223HNew(t)
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	for coord.ComputeId(w.sender) == coord.SelfId() {
		w.key, w.sender = w.other()
	}
	_, recipient := w.other()
	for coord.ComputeId(recipient) != coord.SelfId() {
		_, recipient = w.other()
	}
	relayerKey, relayer := w.other()
	for coord.ComputeId(relayer) != coord.ComputeId(w.sender) || string(relayer) == string(w.sender) {
		relayerKey, relayer = w.other()
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	w.source.Coordinator, w.source.EnableEpochsHandler = coord, flags
	store := it.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	acc, err := store.LoadAccount(recipient)
	require.NoError(t, err)
	require.NoError(t, acc.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
	require.NoError(t, store.SaveAccount(acc))
	root, err := store.Commit()
	require.NoError(t, err)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add(core.BuiltInFunctionESDTTransfer, &vmcommonMocks.BuiltInFunctionExecutableStub{}))
	parseESDT, err := parsers.NewESDTTransferParser(w.source.ProtoMarshalizer)
	require.NoError(t, err)
	types, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: w.source.Converter, ShardCoordinator: coord, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parseESDT, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	args := createArgsForTxProcessor()
	args.Accounts, args.ShardCoordinator, args.TxTypeHandler = store, coord, types
	args.Marshalizer, args.SignMarshalizer, args.Hasher = w.source.ProtoMarshalizer, w.source.SignMarshalizer, w.source.Hasher
	args.PubkeyConv, args.TxVersionChecker, args.EnableEpochsHandler = w.source.Converter, w.source.VersionChecker, flags
	args.EconomicsFee = w.source.FeeHandler
	args.DRWAOriginalSource = &w.source
	selected := &qualF4UnavailableOriginalConsumer{SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("selected destination original must not fall through")
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}}
	sourceOnly := &qualF4UnavailableOriginalProvider{qualF4UnavailableOriginalConsumer: selected}
	args.ScProcessor = sourceOnly
	p, err := transaction.NewTxProcessor(args)
	require.NoError(t, err)
	for _, relayed := range []bool{false, true} {
		tx := w.signed(recipient, "ESDTTransfer@544f4b454e2d616263646566@01", func(tx *nativeTx.Transaction) {
			tx.GasPrice, tx.GasLimit = 1, 100
			if relayed {
				tx.Version = core.InitialVersionOfTransaction + 1
				tx.RelayerAddr = relayer
			}
		})
		if relayed {
			tx.RelayerSignature = w.sign(relayerKey, tx)
		}
		code, e := p.ProcessTransaction(tx)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, e, vm.ErrDRWAExecution)
	}
	require.Equal(t, 2, selected.selected)
	require.Zero(t, sourceOnly.executed)
	require.Zero(t, w.signer.checks.Load(), "no local source cryptographic observation substitutes for missing source evidence")
	current, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, current)
	require.Zero(t, store.JournalLen())
	destination, err := store.GetExistingAccount(recipient)
	require.NoError(t, err)
	user := destination.(state.UserAccountHandler)
	require.Zero(t, user.GetNonce())
	require.Equal(t, big.NewInt(100), user.GetBalance())

	// Independently exercise the new native reservation handoff with the
	// same genuine signed plain original and actual builtin gas computation.
	tx := w.signed(recipient, "ESDTTransfer@544f4b454e2d616263646566@01", func(tx *nativeTx.Transaction) {
		tx.GasPrice, tx.GasLimit = 1, 100
	})
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	gas, err := preprocess.NewGasComputation(args.EconomicsFee, types, flags)
	require.NoError(t, err)
	_, reservation, err := gas.ComputeGasProvidedByTx(coord.ComputeId(tx.SndAddr), coord.SelfId(), tx)
	require.NoError(t, err)
	require.Equal(t, tx.GasLimit, reservation)
	calls := 0
	args.ScProcessor = &qualF6ReservedOriginalConsumer{
		qualF4UnavailableOriginalProvider: sourceOnly,
		observe: func(actual *nativeTx.Transaction, account state.UserAccountHandler, actualHash []byte, reserved uint64) (vmcommon.ReturnCode, error) {
			calls++
			require.Equal(t, tx, actual)
			require.Equal(t, recipient, account.AddressBytes())
			require.Equal(t, hash, actualHash)
			require.Equal(t, reservation, reserved)
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}
	p, err = transaction.NewTxProcessor(args)
	require.NoError(t, err)
	code, e := p.ProcessTransactionWithNativeDestinationReservation(tx, hash, coord.ComputeId(tx.SndAddr), coord.SelfId(), reservation)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, e, vm.ErrDRWAExecution)
	require.Equal(t, 1, calls)
	require.Zero(t, sourceOnly.executed)
	current, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, current)
	require.Zero(t, store.JournalLen())
}

// The observer supplies no source evidence or application. It only records
// the native shard owner's handoff of the admitted ordinary gas reservation.
type qualF6ReservedOriginalConsumer struct {
	*qualF4UnavailableOriginalProvider
	observe func(*nativeTx.Transaction, state.UserAccountHandler, []byte, uint64) (vmcommon.ReturnCode, error)
}

func (s *qualF6ReservedOriginalConsumer) ExecuteDRWANativeDestinationOriginalWithReservation(tx *nativeTx.Transaction,
	destination state.UserAccountHandler, hash []byte, reserved uint64) (vmcommon.ReturnCode, error) {
	return s.observe(tx, destination, hash, reserved)
}
