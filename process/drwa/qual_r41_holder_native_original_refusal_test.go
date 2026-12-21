package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	coreMock "github.com/multiversx/mx-chain-core-go/data/mock"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/guardian"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Test-scoped adapter for transaction.drwaHolderDecisionOriginalSelector and
// transaction.drwaHolderDecisionOriginalExecutor (SP2-44/50). The real
// native transaction processor supplies source authentication. This adapter
// observes only the refused original: no terminal authorization is supplied.
type r41NativeOriginalRefusalConsumer struct {
	*testscommon.SCProcessorMock
	t          *testing.T
	owner      *NativeDirectHolderOwner
	calls      int
	serializer *r41HolderOriginalSerialization
	header     *r41OriginalHeaderRead
}

// Test-scoped HeaderTimeSource service interruption, retaining the real
// accounts owner and the real evaluated header on every available call.
type r41OriginalHeaderRead struct {
	HeaderTimeSource
	remaining   int
	armed       bool
	interrupted bool
}

func (s *r41OriginalHeaderRead) IsInterfaceNil() bool { return s == nil }
func (s *r41OriginalHeaderRead) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	if s.armed {
		s.remaining--
		if s.remaining == 0 {
			s.interrupted = true
			return nil, errF2PriorUnavailable
		}
	}
	return s.HeaderTimeSource.EvaluatedHeaderTimeContext()
}

// An unavailable serializer is an ordinary native service failure. The
// original owner's actual source remains bound to this same serializer;
// successful calls delegate unchanged to the real native codec.
type r41HolderOriginalSerialization struct {
	marshal.Marshalizer
	mode  string
	calls int
	armed bool
}

func (m *r41HolderOriginalSerialization) IsInterfaceNil() bool { return m == nil }
func (m *r41HolderOriginalSerialization) Marshal(v interface{}) ([]byte, error) {
	if _, ok := v.(*nativeTx.Transaction); ok && m.armed && m.mode == "freeze marshal unavailable" {
		m.calls++
		if m.calls == 2 {
			return nil, errF2PriorUnavailable
		}
	}
	return m.Marshalizer.Marshal(v)
}
func (m *r41HolderOriginalSerialization) Unmarshal(v interface{}, b []byte) error {
	if _, ok := v.(*nativeTx.Transaction); ok && m.armed && m.mode == "freeze unmarshal unavailable" {
		return errF2PriorUnavailable
	}
	return m.Marshalizer.Unmarshal(v, b)
}

func (s *r41NativeOriginalRefusalConsumer) SelectDRWAHolderDecisionOriginal(tx *nativeTx.Transaction) bool {
	return s.owner.SelectHolderDecisionOriginal(tx)
}

func (s *r41NativeOriginalRefusalConsumer) ExecuteDRWAHolderDecisionOriginal(tx *nativeTx.Transaction, sender, destination state.UserAccountHandler, auth *nativeValidation.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	s.calls++
	require.NotNil(s.t, auth.NativeSourceAuthorization())
	require.True(s.t, auth.NativeSourceAuthorization().MatchesOriginal(tx, s.owner.args.Holder.args.Coordinator.SelfId()))
	require.Equal(s.t, tx.SndAddr, sender.AddressBytes())
	require.Equal(s.t, tx.RcvAddr, destination.AddressBytes())
	name, args, err := s.owner.args.Source.ArgsParser.ParseCallData(string(tx.Data))
	require.NoError(s.t, err)
	hash := auth.Hash()
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: tx.SndAddr, Arguments: args, AsyncArguments: &vmcommon.AsyncArguments{},
		CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasPrice: tx.GasPrice, GasProvided: tx.GasLimit,
		OriginalTxHash: hash, CurrentTxHash: hash, PrevTxHash: hash}, RecipientAddr: tx.RcvAddr, Function: name}
	if s.serializer != nil {
		s.serializer.calls = 0
		s.serializer.armed = true
		defer func() { s.serializer.armed = false }()
	}
	if s.header != nil {
		s.header.remaining = 3
		s.header.interrupted = false
		s.header.armed = true
		defer func() { s.header.armed = false }()
	}
	out, err := s.owner.ExecuteHolderDecisionOriginal(tx, auth, input, func(*vmcommon.VMOutput, func() error) error {
		s.t.Fatal("missing independent holder authority must not reach terminal continuation")
		return ErrHolderDecisionAdmission
	})
	if s.header != nil {
		require.True(s.t, s.header.interrupted)
	}
	require.Nil(s.t, out)
	require.Error(s.t, err)
	return vmcommon.ExecutionFailed, err
}

func TestQualR41NativeOriginalRefusesUnavailableHolderOwner(t *testing.T) {
	t.Run("unavailable history", func(t *testing.T) { r41NativeOriginalRefusal(t, false) })
	t.Run("real prior root and independent first inventory, unavailable authority", func(t *testing.T) { r41NativeOriginalRefusal(t, true) })
}

func TestQualR41OriginalUnavailableNativeWriterOrSerialization(t *testing.T) {
	for _, mode := range []string{"writer absent", "freeze marshal unavailable", "freeze unmarshal unavailable"} {
		t.Run(mode, func(t *testing.T) { r41NativeOriginalRefusal(t, false, mode) })
	}
}

// SP2-38 holderNativeWriterAuthorityPolicy is not constructed on this
// candidate. Its unavailable service can be represented without supplying
// any appointment, evidence, or authority.
type r41UnavailableWriterAuthorityPolicy struct {
	f1NativeHolderPolicyUnavailable
}

func (*r41UnavailableWriterAuthorityPolicy) WriterAuthorityPolicy(*HeaderTimeContext, HolderDecisionView, HolderAppliedPlaneBinding, []byte, *authorityBody, *authorityBody) (holderWriterAuthorityPolicy, error) {
	return holderWriterAuthorityPolicy{}, ErrHolderDecisionAdmission
}

func (*r41UnavailableWriterAuthorityPolicy) VerifyHolderDecisionEvidence(*HeaderTimeContext, HolderDecisionView, holderDecisionRecord) error {
	return ErrHolderDecisionAdmission
}

func TestQualR41NativeOriginalWriterPolicyUnavailable(t *testing.T) {
	r41NativeOriginalRefusal(t, true, "writer policy unavailable")
}

func TestQualR41NativeOriginalEvaluatedHeaderRecheckUnavailable(t *testing.T) {
	r41NativeOriginalRefusal(t, true, "header recheck unavailable")
}

func r41NativeOriginalRefusal(t *testing.T, withHistory bool, failure ...string) {
	t.Helper()
	mode := ""
	if len(failure) > 0 {
		mode = failure[0]
	}
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	// A new synthetic native block owns the same source for setup, original
	// parsing and the admission read. No writer certificate is provided.
	clock, headerFlags := qualHeaderTimeOwnerAndFlags(t)
	headerFlags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	headerSource := qualClockSource(clock, w.n.store)
	var interruptedHeader *r41OriginalHeaderRead
	if mode == "header recheck unavailable" {
		interruptedHeader = &r41OriginalHeaderRead{HeaderTimeSource: headerSource}
		headerSource = interruptedHeader
	}
	setup, err := NewSetupShard(w.setup.args)
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(headerSource))
	admissionArgs := w.a.args
	admissionArgs.Setup = setup
	admissionArgs.Marshaller, admissionArgs.Hasher = setup.args.Marshaller, setup.args.Hasher
	a, err := NewHolderDecisionAdmission(admissionArgs)
	require.NoError(t, err)
	require.NoError(t, a.SetHeaderTimeSource(headerSource))
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	if mode != "writer absent" {
		require.NoError(t, a.SetAuthority(writer))
	}
	n := newSP222Node(t, w.n.shard, true)
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = w.n.store, a.args.Marshaller, a.args.Hasher
	args.Classes = writer.FinalityClasses()
	// Independent executable activation is unavailable in this fixture.
	args.Activation = func(uint32, uint64) error { return ErrHolderDecisionAdmission }
	// SP2-22/23 NativeHolderHistorySource: existing component first-use
	// inventory, paired with the actual local parent and physical trie.
	// This supplies no origin authority, terminal, or case decision.
	history := &f1NativeHolderHistoryFixture{first: make(map[string]bool)}
	chain, err := blockchain.NewBlockChain(&coreMock.AppStatusHandlerStub{})
	require.NoError(t, err)
	if withHistory {
		historySource := &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}
		args.Source = historySource
		args.HolderPriorChain, args.HolderPriorFlags = chain, headerFlags
		args.RecipientProofTrieDepth = 5
		domain := a.codec.hasher.Compute("labelled fixture deployment identity")
		args.HolderPriorDomain = func() []byte { return domain }
		// Independent executable-activation component premise. Actual
		// holder authority and terminal still remain unavailable.
		args.Activation = func(uint32, uint64) error { return nil }
		if mode == "writer policy unavailable" {
			require.NoError(t, writer.BindNativeRecordOwners(historySource, nil, &r41UnavailableWriterAuthorityPolicy{}))
		} else {
			require.NoError(t, writer.BindNativeRecordOwners(historySource, nil, &f1NativeHolderPolicyUnavailable{}))
		}
	} else {
		require.NoError(t, writer.BindNativeRecordOwners(nil, nil, nil))
	}
	f, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(f, writer, 0, 0))
	if mode == "writer policy unavailable" {
		require.NoError(t, a.BindNativeCurrentControl(setup))
	}

	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, setup, a))
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag)
	fee := &economicsmocks.EconomicsHandlerMock{ComputeTxFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(10) }}
	serializer := &r41HolderOriginalSerialization{Marshalizer: a.codec.marshaller, mode: mode}
	source := nativeValidation.NativeValidationSource{
		ProtoMarshalizer: serializer, SignMarshalizer: qualNativeTxSignMarshalizer,
		Hasher: a.codec.hasher, TxSignHasher: qualNativeTxSignHasher, KeyGen: qualNativeAccountKeyGen,
		Signer: qualNativeSingleSigner, Converter: qualNativeHexConverter,
		VersionChecker: versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), Coordinator: w.n.coord,
		FeeHandler: fee, ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: flags, ChainID: "T",
	}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup, Holder: a, NativeContainer: container, Source: source,
		EnforcedAt: func(uint32, uint64) bool { return true }, Classifier: qualSixRegistered([]byte(sp238SToken))}}
	consumer := &r41NativeOriginalRefusalConsumer{t: t, owner: owner, serializer: serializer, header: interruptedHeader, SCProcessorMock: &testscommon.SCProcessorMock{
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
		Accounts: w.n.store, Hasher: source.Hasher, PubkeyConv: source.Converter, Marshalizer: source.ProtoMarshalizer,
		SignMarshalizer: source.SignMarshalizer, ShardCoordinator: source.Coordinator, ScProcessor: consumer,
		TxFeeHandler: &mock.FeeAccumulatorStub{}, TxTypeHandler: types, EconomicsFee: fee,
		ReceiptForwarder: &mock.IntermediateTransactionHandlerMock{}, BadTxForwarder: &mock.IntermediateTransactionHandlerMock{},
		ScrForwarder: &mock.IntermediateTransactionHandlerMock{}, ArgsParser: source.ArgsParser,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, EnableEpochsHandler: flags, TxVersionChecker: source.VersionChecker,
		GuardianChecker: guarded, TxLogsProcessor: &mock.TxLogsProcessorStub{}, DRWAOriginalSource: &source,
	})
	require.NoError(t, err)

	key, pub := source.KeyGen.GeneratePair()
	sender, err := pub.ToByteArray()
	require.NoError(t, err)
	for attempt := 0; source.Coordinator.ComputeId(sender) != w.n.shard && attempt < 256; attempt++ {
		key, pub = source.KeyGen.GeneratePair()
		sender, err = pub.ToByteArray()
		require.NoError(t, err)
	}
	require.Equal(t, w.n.shard, source.Coordinator.ComputeId(sender))
	for _, addr := range [][]byte{sender, w.holder} {
		account, e := w.n.store.LoadAccount(addr)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
		require.NoError(t, w.n.store.SaveAccount(account))
	}
	w.commit()
	rootAtParent, err := w.n.store.RootHash()
	require.NoError(t, err)
	history.predecessor, history.root = bytes.Clone(n.tipHash), bytes.Clone(rootAtParent)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: rootAtParent,
	}})
	n.imp = f
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer func() { clock.End(ctx); f.EndBlock(false) }()
	_, vectors := f2HolderVectors(t)
	var shape []byte
	for _, v := range vectors {
		if v.Kind == "proof_shape" && v.Name == "certificate-proof-shape-only" {
			shape, err = hex.DecodeString(v.Hex)
			require.NoError(t, err)
		}
	}
	require.Len(t, shape, 310)
	packet, err := a.codec.frame(shape)
	require.NoError(t, err)
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.n.store)
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		name := NativeHolderEligibilityFunction
		if class == HolderFinancialCrimeDecision {
			name = NativeHolderFinancialCrimeFunction
		}
		req := w.request(1)
		req.Class = class
		if withHistory {
			k, e := HolderDecisionKey(class, req.Token, req.Holder)
			require.NoError(t, e)
			history.first[string(k)] = true
			require.NoError(t, writer.decision.owner().(*holderNativeClassOwner).first(ctx, k))
		}
		body := f2ProfileDecisionBody(t, codec, req, 0, true)
		if mode == "writer policy unavailable" {
			k, e := HolderDecisionKey(class, req.Token, req.Holder)
			require.NoError(t, e)
			ceb, dependency, e := a.args.Dependencies.VerifyCurrentEpoch(req.Token, req.CEBEpoch)
			require.NoError(t, e)
			view := HolderDecisionView{Class: class, Token: req.Token, Holder: req.Holder, Key: k,
				CEBEpoch: req.CEBEpoch, Version: 1, CEBHash: ceb, DependencyHash: dependency}
			// Detached normal data, not an authenticated certificate. The
			// actual writer still lacks the independent plane/policy.
			require.ErrorIs(t, writer.VerifyHolderDecisionAuthority(view, body, packet), ErrSetupShard)
			after, at := qualSP224State(t, w.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		}
		tx := &nativeTx.Transaction{SndAddr: sender, RcvAddr: w.holder, Value: big.NewInt(0), GasPrice: 1, GasLimit: 30000,
			ChainID: []byte(source.ChainID), Version: core.InitialVersionOfTransaction,
			Data: []byte(name + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(packet))}
		signing, e := tx.GetDataForSigning(source.Converter, source.SignMarshalizer, source.TxSignHasher)
		require.NoError(t, e)
		tx.Signature, e = source.Signer.Sign(key, signing)
		require.NoError(t, e)
		rc, e := p.ProcessTransaction(tx)
		require.Equal(t, vmcommon.ExecutionFailed, rc)
		if mode == "freeze marshal unavailable" || mode == "freeze unmarshal unavailable" {
			require.ErrorIs(t, e, errF2PriorUnavailable)
		} else {
			require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		}
		after, at := qualSP224State(t, w.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	require.Equal(t, 2, consumer.calls)
	// The actual writer and finality owner are present, but no original
	// terminal was admitted. An ordinary journaled change must roll back.
	boundary, err := newNativeRollbackContainment(w.n.store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		account, e := w.n.store.LoadAccount(sender)
		require.NoError(t, e)
		account.(state.UserAccountHandler).IncreaseNonce(1)
		require.NoError(t, w.n.store.SaveAccount(account))
		return nil, op.completeHolderSuccess(writer)
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, at := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Empty(t, boundary.outputs)
}
