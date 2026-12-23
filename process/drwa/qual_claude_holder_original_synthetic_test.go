package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/guardian"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// claudeHolderOriginalConsumer is the test-scoped adapter of
// qual_r41_holder_native_original_refusal_test.go L96-133 for the
// transaction processor's DRWA holder-original selector/executor. Its
// terminal continuation is SYNTHETIC: finish runs the owner's complete
// callback exactly as selected by the test, not the V2 result owner.
type claudeHolderOriginalConsumer struct {
	*testscommon.SCProcessorMock
	t       *testing.T
	owner   *NativeDirectHolderOwner
	finish  func(*vmcommon.VMOutput, func() error) error
	gas     uint64
	calls   int
	output  *vmcommon.VMOutput
	lastErr error
}

func (s *claudeHolderOriginalConsumer) SelectDRWAHolderDecisionOriginal(tx *nativeTx.Transaction) bool {
	return s.owner.SelectHolderDecisionOriginal(tx)
}

func (s *claudeHolderOriginalConsumer) ExecuteDRWAHolderDecisionOriginal(tx *nativeTx.Transaction, _, _ state.UserAccountHandler, auth *nativeValidation.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	s.calls++
	name, args, err := s.owner.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	require.NoError(s.t, err)
	hash := auth.Hash()
	gas := tx.GasLimit
	if s.gas != 0 {
		gas = s.gas
	}
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: tx.SndAddr, Arguments: args, AsyncArguments: &vmcommon.AsyncArguments{},
		CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasPrice: tx.GasPrice, GasProvided: gas,
		OriginalTxHash: hash, CurrentTxHash: hash, PrevTxHash: hash}, RecipientAddr: tx.RcvAddr, Function: name}
	s.output, s.lastErr = s.owner.ExecuteHolderDecisionOriginal(tx, auth, input, s.finish)
	if s.lastErr != nil {
		return vmcommon.ExecutionFailed, s.lastErr
	}
	return vmcommon.Ok, nil
}

// claudeHolderOriginalWorld adds the native transaction processor of the
// R41 world (L240-302) over the synthetic holder world. Labelled synthetic
// key, balances and fee mock only.
type claudeHolderOriginalWorld struct {
	*claudeHolderWorld
	consumer *claudeHolderOriginalConsumer
	process  func(*nativeTx.Transaction) (vmcommon.ReturnCode, error)
	sign     func(*nativeTx.Transaction)
	sender   []byte
	chainID  string
}

func newClaudeHolderOriginalWorld(t *testing.T) *claudeHolderOriginalWorld {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	a := c.a
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, c.w.setup, a))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	fee := &economicsmocks.EconomicsHandlerMock{ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }}
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: a.codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: a.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: c.w.n.coord,
		FeeHandler: fee, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "T",
	}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: c.w.setup, Holder: a, NativeContainer: container, Source: source,
		EnforcedAt: func(uint32, uint64) bool { return true }, Classifier: qualSixRegistered([]byte(sp238SToken))}}
	consumer := &claudeHolderOriginalConsumer{t: t, owner: owner, SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("selected holder original cannot fall back to generic builtin")
			return vmcommon.ExecutionFailed, ErrHolderDecisionAdmission
		},
	}}
	esdt, err := parsers.NewESDTTransferParser(source.ProtoMarshalizer)
	require.NoError(t, err)
	native, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: source.Converter, ShardCoordinator: source.Coordinator, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdt, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	// The shard's execution classification (option E') with the owner as
	// its selector; the decisions name a SYNTHETIC registry member.
	types := qualSixOriginalTypes(t, native, container, owner)
	guarded, err := guardian.NewGuardedAccount(source.ProtoMarshalizer, forking.NewGenericEpochNotifier(), 2)
	require.NoError(t, err)
	p, err := nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{
		Accounts: c.n.store, Hasher: source.Hasher, PubkeyConv: source.Converter, Marshalizer: source.ProtoMarshalizer,
		SignMarshalizer: source.SignMarshalizer, ShardCoordinator: source.Coordinator, ScProcessor: consumer,
		TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxTypeHandler: types, EconomicsFee: fee,
		ReceiptForwarder: &processMock.IntermediateTransactionHandlerMock{}, BadTxForwarder: &processMock.IntermediateTransactionHandlerMock{},
		ScrForwarder: &processMock.IntermediateTransactionHandlerMock{}, ArgsParser: source.ArgsParser,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, EnableEpochsHandler: flags, TxVersionChecker: source.VersionChecker,
		GuardianChecker: guarded, TxLogsProcessor: &processMock.TxLogsProcessorStub{}, DRWAOriginalSource: &source,
	})
	require.NoError(t, err)
	key, pub := source.KeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	for attempt := 0; source.Coordinator.ComputeId(sender) != c.w.n.shard && attempt < 256; attempt++ {
		key, pub = source.KeyGen.GeneratePair()
		sender, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	require.Equal(t, c.w.n.shard, source.Coordinator.ComputeId(sender))
	for _, addr := range [][]byte{sender, c.w.holder} {
		account, e := c.n.store.LoadAccount(addr)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100))) // labelled synthetic balance
		require.NoError(t, c.n.store.SaveAccount(account))
	}
	c.w.commit()
	sign := func(tx *nativeTx.Transaction) {
		signing, e := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		tx.Signature, e = source.Signer.Sign(key, signing)
		require.NoError(t, e)
	}
	return &claudeHolderOriginalWorld{claudeHolderWorld: c, consumer: consumer, process: p.ProcessTransaction, sign: sign, sender: sender, chainID: source.ChainID}
}

// transaction is the signed native original carrying req.
func (o *claudeHolderOriginalWorld) transaction(req HolderDecisionRequest, nonce uint64) *nativeTx.Transaction {
	name := NativeHolderEligibilityFunction
	if req.Class == HolderFinancialCrimeDecision {
		name = NativeHolderFinancialCrimeFunction
	}
	tx := &nativeTx.Transaction{Nonce: nonce, SndAddr: o.sender, RcvAddr: req.Holder, Value: big.NewInt(0), GasPrice: 1, GasLimit: 30000,
		ChainID: []byte(o.chainID), Version: core.InitialVersionOfTransaction,
		Data: []byte(name + "@" + hex.EncodeToString(req.Body) + "@" + hex.EncodeToString(req.Certificate))}
	o.sign(tx)
	return tx
}

// The actual native transaction processor authenticates the synthetic
// signed original; the native holder owner stages the synthetic decision
// through the sole writer, and the selected terminal continuation completes
// the success association once. Refused continuations roll back.
func TestQualClaudeHolderSyntheticNativeOriginal(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			o := newClaudeHolderOriginalWorld(t)
			req, view, ctx := o.prepare(class, o.w.holder)
			defer o.clock.End(ctx)
			var terminals int
			o.consumer.finish = func(out *vmcommon.VMOutput, complete func() error) error {
				terminals++
				require.Equal(t, vmcommon.Ok, out.ReturnCode)
				require.Less(t, out.GasRemaining, uint64(30000))
				return complete()
			}
			rc, err := o.process(o.transaction(req, 0))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, rc)
			require.Equal(t, 1, o.consumer.calls)
			require.Equal(t, 1, terminals)
			require.NotNil(t, o.consumer.output)
			pk, err := o.codec.profileKey(req.Holder)
			require.NoError(t, err)
			o.pending(pk)
			decision := o.pending(view.Key)
			successKey, err := o.codec.holderSuccessKey(o.a.codec.hasher.Compute(string(decision)))
			require.NoError(t, err)
			stored, err := o.n.imp.records.read(successKey)
			require.NoError(t, err)
			association, err := o.codec.decodeHolderSuccess(stored)
			require.NoError(t, err)
			require.Equal(t, o.a.args.Coordinator.SelfId(), association.destinationShard)
		})
	}
}

// Each synthetic terminal continuation answer refuses the original; the
// native journal rolls back and no association is written.
func TestQualClaudeHolderSyntheticNativeOriginalTerminalRefusals(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	req, view, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
	defer o.clock.End(ctx)
	sentinel := errClaudeHolderRollback
	for _, tc := range []struct {
		name   string
		gas    uint64
		finish func(*vmcommon.VMOutput, func() error) error
	}{
		{name: "continuation not run", finish: func(*vmcommon.VMOutput, func() error) error { return nil }},
		{name: "continuation error swallowed", finish: func(_ *vmcommon.VMOutput, complete func() error) error {
			_ = complete()
			return vm.DRWALocalRecordFault("test terminal continuation unavailable", sentinel)
		}},
		{name: "continuation run twice", finish: func(_ *vmcommon.VMOutput, complete func() error) error {
			require.NoError(t, complete())
			return complete()
		}},
		{name: "output changed before the continuation", finish: func(out *vmcommon.VMOutput, complete func() error) error {
			out.GasRemaining++
			return complete()
		}},
		{name: "output changed after the continuation", finish: func(out *vmcommon.VMOutput, complete func() error) error {
			e := complete()
			out.ReturnMessage = "labelled synthetic change"
			return e
		}},
		{name: "association save unavailable in the continuation", finish: func(_ *vmcommon.VMOutput, complete func() error) error {
			regular := o.a.codec.state.accounts
			o.a.codec.state.accounts = &claudeHolderAccountsFault{AccountsAdapter: regular, saveErr: sentinel}
			defer func() { o.a.codec.state.accounts = regular }()
			return complete()
		}},
		{name: "original gas below the writer reserve", gas: 1, finish: func(*vmcommon.VMOutput, func() error) error {
			t.Fatal("an underfunded original must not reach its terminal")
			return nil
		}},
		// BLOCKABORT H4: the native terminal owner publicly refuses the
		// original (excess gas) before the private completion.
		{name: "terminal refusal before the continuation", finish: func(*vmcommon.VMOutput, func() error) error {
			return vm.NewDRWAPublicError("DRWA native operation refused", fmt.Errorf("%w: TEST ONLY excess gas", vm.ErrDRWADirectHolderRefused))
		}},
	} {
		o.consumer.finish, o.consumer.gas = tc.finish, tc.gas
		root, journal := qualSP224State(t, o.n.store)
		calls := o.consumer.calls
		rc, err := o.process(o.transaction(req, 0))
		require.Error(t, err, tc.name)
		require.NotEqual(t, vmcommon.Ok, rc, tc.name)
		require.Equal(t, calls+1, o.consumer.calls, tc.name)
		require.Nil(t, o.consumer.output, tc.name)
		want := vm.ErrDRWAExecution
		if tc.gas != 0 {
			want = ErrCarrierUnderfunded
		}
		if tc.name == "association save unavailable in the continuation" {
			want = sentinel
		}
		if tc.gas != 0 || tc.name == "terminal refusal before the continuation" {
			// BLOCKABORT: a refusal by the original's own content is public,
			// never a DRWA execution fault (the processor ends it as an
			// ordinary failed transaction).
			require.ErrorIs(t, err, vm.ErrDRWADirectHolderRefused, tc.name)
			require.False(t, errors.Is(err, vm.ErrDRWAExecution), tc.name)
			if tc.gas == 0 {
				want = vm.ErrDRWADirectHolderRefused
			}
		}
		require.ErrorIs(t, err, want, tc.name)
		if tc.name == "continuation run twice" {
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		}
		if tc.name == "continuation error swallowed" {
			require.ErrorIs(t, err, sentinel)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		}
		after, at := qualSP224State(t, o.n.store)
		require.Equal(t, root, after, tc.name)
		require.Equal(t, journal, at, tc.name)
		raw, e := o.n.imp.records.key("pending", view.Key)
		require.NoError(t, e, tc.name)
		pending, e := o.n.imp.records.read(raw)
		require.NoError(t, e, tc.name)
		require.Empty(t, pending, tc.name)
		require.True(t, bytes.Equal(req.Holder, o.w.holder))
	}
}

func TestY04HolderTerminalDeterministicCauseReachesFirstConsumer(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	req, _, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
	defer o.clock.End(ctx)
	cause := errors.New("test deterministic native terminal refusal")
	o.consumer.finish = func(*vmcommon.VMOutput, func() error) error { return cause }
	root, journal := qualSP224State(t, o.n.store)
	code, err := o.process(o.transaction(req, 0))
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	require.Equal(t, 1, o.consumer.calls)
	require.Nil(t, o.consumer.output)
	after, afterJournal := qualSP224State(t, o.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
