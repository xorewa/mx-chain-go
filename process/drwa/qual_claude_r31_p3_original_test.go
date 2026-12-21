package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/process"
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

// claudeR31P3OriginalCapture is a test-scoped adapter for the transaction
// processor's drwaOriginalSelector/drwaOriginalExecutor (the pattern of
// qual_claude_holder_original_synthetic_test.go L33-65). The real native
// transaction processor authenticates each signed original and attaches its
// native source observation; this adapter only keeps that observation and
// refuses. It supplies no authority, no effect and no supply owner.
type claudeR31P3OriginalCapture struct {
	*testscommon.SCProcessorMock
	calls int
	tx    *nativeTx.Transaction
	auth  *nativeValidation.LeaseOriginalAuthentication
}

func (c *claudeR31P3OriginalCapture) SelectDRWADirectHolderOriginal(*nativeTx.Transaction) bool {
	return true
}

func (c *claudeR31P3OriginalCapture) ExecuteDRWADirectHolderOriginal(tx *nativeTx.Transaction, _, _ state.UserAccountHandler,
	auth *nativeValidation.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	c.calls++
	c.tx, c.auth = tx, auth
	return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
}

// claudeR31P3Originals is the entry-264 synthetic P3 world
// (claudeF09P3NewWorld) plus the real native transaction processor of the
// R41 world over the same store, Setup coordinator and codec. Labelled
// synthetic key, balance and fee mock only.
type claudeR31P3Originals struct {
	w       *claudeF09P3World
	capture *claudeR31P3OriginalCapture
	process func(*nativeTx.Transaction) (vmcommon.ReturnCode, error)
	// unbound processes with the pre-binding classification; types is the
	// bound execution classification (owner entry 331, option E').
	unbound func(*nativeTx.Transaction) (vmcommon.ReturnCode, error)
	types   process.TxTypeHandler
	sign    func(*nativeTx.Transaction)
	parser  process.ArgumentsParser
	sender  []byte
	chainID string
}

func newClaudeR31P3Originals(t *testing.T) *claudeR31P3Originals {
	t.Helper()
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	coord := w.setup.args.Coordinator
	container := builtInFunctions.NewBuiltInFunctionContainer()
	// The two reserved native entries exactly as the node factory installs
	// them; neither is executed by this adapter.
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, w.setup))
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.admission))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	fee := &economicsmocks.EconomicsHandlerMock{ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }}
	parser := smartContract.NewArgumentParser()
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: w.setup.codec.marshaller, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: w.setup.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: coord,
		FeeHandler: fee, ArgsParser: parser, EnableEpochsHandler: flags, ChainID: "T",
	}
	capture := &claudeR31P3OriginalCapture{SCProcessorMock: &testscommon.SCProcessorMock{
		ExecuteBuiltInFunctionCalled: func(data.TransactionHandler, state.UserAccountHandler, state.UserAccountHandler) (vmcommon.ReturnCode, error) {
			t.Fatal("a selected original cannot fall back to the generic built-in")
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}}
	esdt, err := parsers.NewESDTTransferParser(source.ProtoMarshalizer)
	require.NoError(t, err)
	native, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: source.Converter, ShardCoordinator: coord, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdt, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	// The shard's execution classification (option E'): the originals name
	// the fixture's token, a SYNTHETIC registry member.
	types := qualSixOriginalTypes(t, native, container, qualSixOriginalSelector(w.setup, w.admission, source, w.ceb.body.token))
	// The pre-binding classification (no selector bound): every call naming
	// an installed original is classified as it. Used only to obtain the real
	// processor's source observation of an original whose body is not that
	// function's own (the bind refusals below).
	unbound, err := NewNativeCarrierTxTypes(native, container)
	require.NoError(t, err)
	guarded, err := guardian.NewGuardedAccount(source.ProtoMarshalizer, forking.NewGenericEpochNotifier(), 2)
	require.NoError(t, err)
	processorOf := func(classifier process.TxTypeHandler) process.TransactionProcessor {
		created, e := nativeValidation.NewTxProcessor(nativeValidation.ArgsNewTxProcessor{
			Accounts: w.store, Hasher: source.Hasher, PubkeyConv: source.Converter, Marshalizer: source.ProtoMarshalizer,
			SignMarshalizer: source.SignMarshalizer, ShardCoordinator: coord, ScProcessor: capture,
			TxFeeHandler: &processMock.FeeAccumulatorStub{}, TxTypeHandler: classifier, EconomicsFee: fee,
			ReceiptForwarder: &processMock.IntermediateTransactionHandlerMock{}, BadTxForwarder: &processMock.IntermediateTransactionHandlerMock{},
			ScrForwarder: &processMock.IntermediateTransactionHandlerMock{}, ArgsParser: parser,
			EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, EnableEpochsHandler: flags, TxVersionChecker: source.VersionChecker,
			GuardianChecker: guarded, TxLogsProcessor: &processMock.TxLogsProcessorStub{}, DRWAOriginalSource: &source,
		})
		require.NoError(t, e)
		return created
	}
	p, pUnbound := processorOf(types), processorOf(unbound)
	key, pub := source.KeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	for attempt := 0; coord.ComputeId(sender) != coord.SelfId() && attempt < 256; attempt++ {
		key, pub = source.KeyGen.GeneratePair()
		sender, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	require.Equal(t, coord.SelfId(), coord.ComputeId(sender))
	account, err := w.store.LoadAccount(sender)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100))) // labelled synthetic balance
	require.NoError(t, w.store.SaveAccount(account))
	_, err = w.store.Commit()
	require.NoError(t, err)
	sign := func(tx *nativeTx.Transaction) {
		signing, e := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		tx.Signature, e = source.Signer.Sign(key, signing)
		require.NoError(t, e)
	}
	return &claudeR31P3Originals{w: w, capture: capture, process: p.ProcessTransaction, unbound: pUnbound.ProcessTransaction,
		types: types, sign: sign, parser: parser, sender: sender, chainID: source.ChainID}
}

// authenticate signs one native original from the synthetic sender and
// runs it through the real native transaction processor. It returns the
// genuine native source observation the processor attached to it.
func (o *claudeR31P3Originals) authenticate(t *testing.T, receiver, callData []byte) (*nativeTx.Transaction,
	*nativeValidation.NativeOriginalSourceAuthorization, []byte) {
	t.Helper()
	return o.authenticateBy(t, o.process, receiver, callData)
}

// authenticateUnbound is authenticate on the pre-binding classification. On
// the bound shard an original whose body is not its function's own names no
// token and takes upstream's path (requireUpstreamClass).
func (o *claudeR31P3Originals) authenticateUnbound(t *testing.T, receiver, callData []byte) (*nativeTx.Transaction,
	*nativeValidation.NativeOriginalSourceAuthorization, []byte) {
	t.Helper()
	return o.authenticateBy(t, o.unbound, receiver, callData)
}

// requireUpstreamClass: on the bound execution classification the call data
// keeps upstream's classification (a self-call: move balance), so the DRWA
// route never selects it.
func (o *claudeR31P3Originals) requireUpstreamClass(t *testing.T, receiver, callData []byte) {
	t.Helper()
	tx := &nativeTx.Transaction{SndAddr: bytes.Clone(o.sender), RcvAddr: bytes.Clone(receiver), Value: big.NewInt(0),
		GasPrice: 1, GasLimit: 60000, ChainID: []byte(o.chainID), Version: core.InitialVersionOfTransaction, Data: bytes.Clone(callData)}
	first, second, _ := o.types.ComputeTransactionType(tx)
	require.Equal(t, process.MoveBalance, first)
	require.Equal(t, process.MoveBalance, second)
}

func (o *claudeR31P3Originals) authenticateBy(t *testing.T, run func(*nativeTx.Transaction) (vmcommon.ReturnCode, error),
	receiver, callData []byte) (*nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization, []byte) {
	t.Helper()
	tx := &nativeTx.Transaction{SndAddr: bytes.Clone(o.sender), RcvAddr: bytes.Clone(receiver), Value: big.NewInt(0),
		GasPrice: 1, GasLimit: 60000, ChainID: []byte(o.chainID), Version: core.InitialVersionOfTransaction, Data: bytes.Clone(callData)}
	o.sign(tx)
	calls := o.capture.calls
	code, err := run(tx)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, calls+1, o.capture.calls, "the real processor reached the selected original once")
	require.Same(t, tx, o.capture.tx)
	source := o.capture.auth.NativeSourceAuthorization()
	require.NotNil(t, source, "the native processor attached its source observation")
	require.True(t, source.MatchesOriginal(tx, o.w.setup.args.Coordinator.SelfId()))
	return tx, source, bytes.Clone(o.capture.auth.Hash())
}

// payload is the TEST ONLY labelled synthetic first-supply call data of
// claudeF09P3Payload for the synthetic sender, and its two raw arguments.
func (o *claudeR31P3Originals) payload(t *testing.T) ([]byte, []byte, []byte, supplyActionBody) {
	t.Helper()
	callData, raw, body := claudeF09P3Payload(t, o.w.setup, o.sender, o.w.ceb.body.token, 20)
	parts := bytes.Split(callData, []byte("@"))
	require.Len(t, parts, 3)
	require.Equal(t, NativeInitialSupplyFunctionName, string(parts[0]))
	pair, err := hex.DecodeString(string(parts[2]))
	require.NoError(t, err)
	return callData, raw, pair, body
}

// outer is the native original's direct built-in input, shaped as the
// processorV2 builder emits it for the authenticated original.
func (o *claudeR31P3Originals) outer(t *testing.T, tx *nativeTx.Transaction, hash []byte) *vmcommon.ContractCallInput {
	t.Helper()
	name, arguments, err := o.parser.ParseCallData(string(tx.Data))
	require.NoError(t, err)
	return &vmcommon.ContractCallInput{Function: name, RecipientAddr: bytes.Clone(tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: arguments, AsyncArguments: &vmcommon.AsyncArguments{},
			CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
			OriginalTxHash: bytes.Clone(hash), CurrentTxHash: bytes.Clone(hash), PrevTxHash: bytes.Clone(hash)}}
}

// P3-017 (nativeInitialSupplyIngress.go:162). A genuinely authenticated,
// structurally complete self-addressed first-supply original passes every
// later VerifiedInitialSupply check: with the three owners attached the
// plan is returned. The same original on an ingress that is not ready (the
// product ingress, or any one owner absent) is refused by the readiness
// check alone.
func TestQualClaudeR31P3VerifiedSupplyRefusesUnreadyIngress(t *testing.T) {
	o := newClaudeR31P3Originals(t)
	callData, raw, pair, body := o.payload(t)
	tx, source, hash := o.authenticate(t, o.sender, callData)
	outer := o.outer(t, tx, hash)
	require.Equal(t, [][]byte{raw, pair}, outer.Arguments)
	header := &HeaderTimeContext{}
	limits := claudeF09P3Limits()
	root, journal := qualSP224State(t, o.w.store)

	// Positive control: the test-only owners refuse every call, but
	// VerifiedInitialSupply consults none of them; presence alone is
	// readiness. Every later check accepts this original.
	ready := &nativeFirstSupplyIngress{setup: o.w.setup, holder: o.w.admission,
		resources: &f09ResourceOwner{}, policy: &f6UnavailableSupplyActionPolicy{}, programme: &f09ProgrammeOwner{}}
	require.True(t, ready.ready(o.w.setup))
	plan, err := ready.VerifiedInitialSupply(header, tx, source, outer, limits)
	require.NoError(t, err)
	require.Equal(t, body, plan.body)
	require.Same(t, ready.policy, plan.policy)
	require.Same(t, ready.programme, plan.programme)
	require.Equal(t, core.BuiltInFunctionESDTLocalMint, plan.inner.Function)
	require.Equal(t, o.sender, plan.inner.CallerAddr)
	require.Equal(t, o.sender, plan.inner.RecipientAddr)

	for _, tc := range []struct {
		name    string
		ingress func() *nativeFirstSupplyIngress
	}{
		{"product ingress without owners", func() *nativeFirstSupplyIngress { return o.w.ingress }},
		{"resources absent", func() *nativeFirstSupplyIngress { x := *ready; x.resources = nil; return &x }},
		{"policy absent", func() *nativeFirstSupplyIngress { x := *ready; x.policy = nil; return &x }},
		{"programme absent", func() *nativeFirstSupplyIngress { x := *ready; x.programme = nil; return &x }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ingress := tc.ingress()
			require.False(t, ingress.ready(ingress.setup))
			got, e := ingress.VerifiedInitialSupply(header, tx, source, outer, limits)
			require.ErrorIs(t, e, errSupplyAccounting)
			require.Equal(t, nativeInitialSupply{}, got)
		})
	}
	// The positive control still holds after the refusals.
	plan, err = ready.VerifiedInitialSupply(header, tx, source, outer, limits)
	require.NoError(t, err)
	require.Equal(t, body, plan.body)
	after, afterJournal := qualSP224State(t, o.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// P3-026 (nativeInitialSupplyActionPolicy.go:129). A genuinely
// authenticated original carrying the exact first-supply call data of its
// own signer, but addressed to another account, is not the self-call supply
// original. The same call data addressed to the signer binds.
func TestQualClaudeR31P3BindRefusesAuthenticatedOriginalToAnotherAccount(t *testing.T) {
	o := newClaudeR31P3Originals(t)
	callData, raw, _, _ := o.payload(t)
	policy, err := o.w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	limits := claudeF09P3Limits()

	self, selfSource, _ := o.authenticate(t, o.sender, callData)
	bound, err := policy.bindInitialSupplyAction(self, selfSource, o.parser, limits)
	require.NoError(t, err)
	require.Equal(t, raw, bound.payload)

	coord := o.w.setup.args.Coordinator
	other := bytes.Clone(o.sender)
	for other[0]++; coord.ComputeId(other) != coord.SelfId(); other[0]++ {
	}
	require.NotEqual(t, o.sender, other)
	tx, source, _ := o.authenticate(t, other, callData)
	require.Equal(t, self.Data, tx.Data)
	root, journal := qualSP224State(t, o.w.store)
	refused, err := policy.bindInitialSupplyAction(tx, source, o.parser, limits)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Nil(t, refused)
	require.Nil(t, o.w.ingress.policy, "binding never installs the owner")
	after, afterJournal := qualSP224State(t, o.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// P3-028 (nativeInitialSupplyActionPolicy.go:133). A genuinely
// authenticated self-addressed original whose call data names another
// reserved native function, with the exact first-supply arguments and the
// native parser, is refused: the canonical re-encoding of its call data is
// consistent, so only the function name check refuses it.
func TestQualClaudeR31P3BindRefusesAuthenticatedOriginalOfAnotherFunction(t *testing.T) {
	o := newClaudeR31P3Originals(t)
	_, raw, pair, _ := o.payload(t)
	policy, err := o.w.ingress.newClassifiedInitialSupplyActionPolicy(nil)
	require.NoError(t, err)
	limits := claudeF09P3Limits()

	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		t.Run(name, func(t *testing.T) {
			callData := []byte(name + "@" + hex.EncodeToString(raw) + "@" + hex.EncodeToString(pair))
			o.requireUpstreamClass(t, o.sender, callData)
			tx, source, _ := o.authenticateUnbound(t, o.sender, callData)
			parsed, arguments, e := o.parser.ParseCallData(string(tx.Data))
			require.NoError(t, e)
			require.Equal(t, name, parsed)
			require.Equal(t, [][]byte{raw, pair}, arguments)
			root, journal := qualSP224State(t, o.w.store)
			refused, e := policy.bindInitialSupplyAction(tx, source, o.parser, limits)
			require.ErrorIs(t, e, errSupplyAccounting)
			require.Nil(t, refused)
			after, afterJournal := qualSP224State(t, o.w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
