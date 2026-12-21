package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	processBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// Owner entry 331, option E' (the three user-originated native originals:
// DRWASupplyChange, DRWASetEligibilityDecision, DRWASetFinancialCrimeDecision).
//
// The shard has two classifications over one inner (upstream) classifier and
// one built-in container:
//   - execution (transaction and smart-contract processors): a call naming an
//     installed original is its built-in only when its payload names a token
//     the shard registry holds, or the registry cannot answer;
//   - state-free (gas computation, preprocessors, transaction coordinator,
//     which also run on a block proposal outside its execution): a call naming
//     an installed original is its built-in when its payload structurally
//     names a token, reading no registry state.
//
// The tests below pin, over a corpus of payload shapes, registry states and
// transaction shapes:
//   - subset: execution classifies a call as the built-in only if the
//     state-free classification does; otherwise execution keeps exactly the
//     inner classifier's types;
//   - uniformity: the state-free classification and the gas it computes do
//     not depend on the registry state, so two nodes whose execution has
//     reached different blocks (one has seen the registering block, one has
//     not, one is not ready) count the same gas for the same proposal;
//   - no refund hazard: the gas the state-free classification provides is
//     never less than the gas the execution classification provides.

const (
	qualSixERegistered = "RWAR-abcdef"
	qualSixEOrdinary   = "RWAO-abcdef"
)

// qualSixEWorld is the corpus fixture: the classified execution shard's setup
// and holder admission of the F09 P3 world, the three installed originals, a
// native validation source and the inner upstream classifier.
type qualSixEWorld struct {
	w         *claudeF09P3World
	container vmcommon.BuiltInFunctionContainer
	source    nativeValidation.NativeValidationSource
	inner     process.TxTypeHandler
	flags     common.EnableEpochsHandler
	sender    []byte
	other     []byte
	contract  []byte
}

func newQualSixEWorld(t *testing.T) *qualSixEWorld {
	t.Helper()
	w := claudeF09P3NewWorld(t, []byte{0x03, 0xe8}, nil)
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeInitialSupplyOriginal(container, w.setup))
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.admission))
	// SCDeployFlag: the gas computation's current path (gasComputation.go
	// ComputeGasProvidedByTx), as on every production epoch.
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.PenalizedTooMuchGasFlag, common.BuiltInFunctionsFlag,
		common.ESDTMetadataContinuousCleanupFlag, common.FixRelayedBaseCostFlag, common.RelayedTransactionsV3Flag, common.SCDeployFlag)
	source := nativeValidation.NativeValidationSource{ProtoMarshalizer: w.setup.codec.marshaller, ArgsParser: smartContract.NewArgumentParser(),
		Coordinator: w.setup.args.Coordinator, Converter: qualNativeHexConverter, EnableEpochsHandler: flags}
	esdt, err := parsers.NewESDTTransferParser(w.setup.codec.marshaller)
	require.NoError(t, err)
	inner, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: qualNativeHexConverter, ShardCoordinator: w.setup.args.Coordinator, BuiltInFunctions: container,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdt, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	coord := w.setup.args.Coordinator
	user := func(seed byte) []byte {
		for i := 0; i < 256; i++ {
			address := bytes.Repeat([]byte{seed}, 32)
			address[31] = byte(i)
			if coord.ComputeId(address) == coord.SelfId() {
				return address
			}
		}
		t.Fatal("no address in this shard")
		return nil
	}
	contract := append(make([]byte, 8), bytes.Repeat([]byte{0x05}, 24)...)
	return &qualSixEWorld{w: w, container: container, source: source, inner: inner, flags: flags,
		sender: user(0x11), other: user(0x22), contract: contract}
}

// classifiers returns the shard's two classifications with the given
// selector bound (nil: unbound).
func (e *qualSixEWorld) classifiers(t *testing.T, selector NativeOriginalSelector) (execution, stateFree process.TxTypeHandler) {
	t.Helper()
	wrapped, err := NewNativeCarrierTxTypes(e.inner, e.container)
	require.NoError(t, err)
	if selector != nil {
		require.NoError(t, wrapped.(*nativeCarrierTxTypes).BindNativeOriginals(selector))
	}
	return wrapped, wrapped.(*nativeCarrierTxTypes).StateFree()
}

// qualSixERegistry is one node's registry answer at one moment.
type qualSixERegistry struct {
	name     string
	classify *ShardClassification
}

func qualSixERegistries() []qualSixERegistry {
	return []qualSixERegistry{
		// The node has executed the block that registered the token.
		{"ahead-registered", qualSixRegistered([]byte(qualSixERegistered))},
		// The node has not executed it yet: every token is ordinary.
		{"behind-ordinary", qualSixRegistered(nil)},
		// The node's registry is not ready (BeginExecution not yet run or a
		// store fault): every classification is unresolved.
		{"unresolved", NewShardClassification(nil)},
	}
}

func (e *qualSixEWorld) selector(registry *ShardClassification) *NativeDirectHolderOwner {
	return &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Classifier: registry, Setup: e.w.setup,
		Holder: e.w.admission, Source: e.source}}
}

func qualSixEU64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

// decisionBody is a structurally complete holder decision record of the
// class for the token, as the holder record codec frames it.
func (e *qualSixEWorld) decisionBody(t *testing.T, class HolderDecisionClass, token string) []byte {
	t.Helper()
	records, err := newHolderRecordCodec(e.w.admission.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	holder := bytes.Repeat([]byte{0x07}, len(core.SystemAccountAddress))
	commitment := bytes.Repeat([]byte{0x09}, 32)
	fields := [][]byte{[]byte(token), holder, qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), {1}, qualSixEU64(30), commitment, qualSixEU64(1)}
	if class == HolderEligibilityDecision {
		fields = [][]byte{[]byte(token), holder, qualSixEU64(1), qualSixEU64(1), qualSixEU64(1), {1}, {1}, {1}, {0}, {0},
			qualSixEU64(10), qualSixEU64(20), commitment, qualSixEU64(1)}
	}
	raw, err := records.frame(fields...)
	require.NoError(t, err)
	decoded, err := records.decision(class, raw)
	require.NoError(t, err, "the fixture body is a structurally complete decision")
	require.Equal(t, []byte(token), decoded.identity.token)
	return raw
}

// supplyBody is the first-supply action record naming the token.
func (e *qualSixEWorld) supplyBody(t *testing.T, token string) []byte {
	t.Helper()
	callData, raw, _ := claudeF09P3Payload(t, e.w.setup, e.sender, []byte(token), 20)
	require.True(t, bytes.HasPrefix(callData, []byte(NativeInitialSupplyFunctionName+"@")))
	return raw
}

// relabel re-frames a supply body with another action label (a structurally
// framed record that is not a supply action).
func (e *qualSixEWorld) relabel(t *testing.T, raw []byte) []byte {
	t.Helper()
	codec := *e.w.setup.codec
	codec.maxBytes = len(raw) + 64
	fields, err := codec.unframeBatch(true, raw, 19)
	require.NoError(t, err)
	fields[0] = []byte("DRWA/SUPPLY_ACTION/experimental2")
	out, err := codec.frameBatch(true, fields...)
	require.NoError(t, err)
	return out
}

type qualSixEPayload struct {
	label string
	data  string
	// names: the payload structurally names a token (the state-free
	// classification selects it); token: the token it names.
	names bool
	token string
}

func qualSixEArgs(parts ...[]byte) string {
	out := ""
	for _, part := range parts {
		out += "@" + hex.EncodeToString(part)
	}
	return out
}

// payloads is the corpus of call data for every installed original name, and
// of other names for control.
func (e *qualSixEWorld) payloads(t *testing.T) []qualSixEPayload {
	t.Helper()
	supply := map[string][]byte{qualSixERegistered: e.supplyBody(t, qualSixERegistered), qualSixEOrdinary: e.supplyBody(t, qualSixEOrdinary)}
	eligibility := map[string][]byte{qualSixERegistered: e.decisionBody(t, HolderEligibilityDecision, qualSixERegistered),
		qualSixEOrdinary: e.decisionBody(t, HolderEligibilityDecision, qualSixEOrdinary)}
	crime := map[string][]byte{qualSixERegistered: e.decisionBody(t, HolderFinancialCrimeDecision, qualSixERegistered),
		qualSixEOrdinary: e.decisionBody(t, HolderFinancialCrimeDecision, qualSixEOrdinary)}
	own := map[string]map[string][]byte{NativeInitialSupplyFunctionName: supply, NativeHolderEligibilityFunction: eligibility,
		NativeHolderFinancialCrimeFunction: crime}
	pair := []byte{0x0a}
	var out []qualSixEPayload
	for _, name := range []string{NativeInitialSupplyFunctionName, NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		body := own[name][qualSixERegistered]
		garbage := map[string]string{
			"bare":            name,
			"empty-argument":  name + "@",
			"one-zero":        name + "@00",
			"two-short":       name + "@01@02",
			"not-hex":         name + "@zz@0a",
			"empty-first":     name + "@@0a",
			"one-argument":    name + qualSixEArgs(body),
			"three-arguments": name + qualSixEArgs(body, pair, pair),
			"truncated":       name + qualSixEArgs(body[:len(body)-1], pair),
			"extended":        name + qualSixEArgs(append(bytes.Clone(body), 0x00), pair),
			"token-only":      name + qualSixEArgs([]byte(qualSixERegistered), pair),
		}
		for label, data := range garbage {
			out = append(out, qualSixEPayload{label: name + "/" + label, data: data})
		}
		// A structurally valid body of another original under this name.
		for other, bodies := range own {
			if other == name {
				continue
			}
			// Never named: the supply record has 19 fields, an eligibility
			// decision 14 and a financial-crime decision 9.
			out = append(out, qualSixEPayload{label: name + "/body-of-" + other, data: name + qualSixEArgs(bodies[qualSixERegistered], pair)})
		}
		if name == NativeInitialSupplyFunctionName {
			out = append(out, qualSixEPayload{label: name + "/other-action-label", data: name + qualSixEArgs(e.relabel(t, body), pair)})
		}
		for _, token := range []string{qualSixERegistered, qualSixEOrdinary} {
			out = append(out, qualSixEPayload{label: name + "/frame-" + token, data: name + qualSixEArgs(own[name][token], pair),
				names: true, token: token})
		}
	}
	for label, data := range map[string]string{
		"esdt-transfer":  core.BuiltInFunctionESDTTransfer + qualSixEArgs([]byte(qualSixERegistered), []byte{1}),
		"registry-delta": RegistryDeltaFunctionName + "@00@00@00",
		"no-data":        "",
		"ordinary-call":  "endpoint@00",
		"move-memo":      "hello",
	} {
		out = append(out, qualSixEPayload{label: "other/" + label, data: data})
	}
	return out
}

type qualSixEShape struct {
	label    string
	receiver []byte
	value    int64
	relayed  bool
}

func (e *qualSixEWorld) shapes() []qualSixEShape {
	return []qualSixEShape{
		{label: "self", receiver: e.sender},
		{label: "to-user", receiver: e.other},
		{label: "to-user-value", receiver: e.other, value: 1},
		{label: "to-contract", receiver: e.contract},
		{label: "relayed-self", receiver: e.sender, relayed: true},
	}
}

func (e *qualSixEWorld) tx(p qualSixEPayload, s qualSixEShape) *nativeTx.Transaction {
	tx := &nativeTx.Transaction{Nonce: 1, SndAddr: bytes.Clone(e.sender), RcvAddr: bytes.Clone(s.receiver), Value: big.NewInt(s.value),
		GasPrice: 1, GasLimit: 5_000_000, Data: []byte(p.data), ChainID: []byte("T"), Version: 1}
	if s.relayed {
		tx.RelayerAddr, tx.RelayerSignature = bytes.Repeat([]byte{0x33}, 32), []byte("relayer")
	}
	return tx
}

type qualSixETypes struct{ sender, destination process.TransactionType }

func qualSixEClassify(classifier process.TxTypeHandler, tx data.TransactionHandler) qualSixETypes {
	first, second, _ := classifier.ComputeTransactionType(tx)
	again, againSecond, _ := classifier.ComputeTransactionTypeInEpoch(tx, 12)
	if again != first || againSecond != second {
		return qualSixETypes{process.InvalidTransaction, process.InvalidTransaction}
	}
	return qualSixETypes{first, second}
}

var qualSixEBuiltIn = qualSixETypes{process.BuiltInFunctionCall, process.BuiltInFunctionCall}

func qualSixEGas(t *testing.T, classifier process.TxTypeHandler, flags common.EnableEpochsHandler, tx data.TransactionHandler) (uint64, uint64) {
	t.Helper()
	fees := &economicsmocks.EconomicsHandlerMock{ComputeGasLimitCalled: func(tx data.TransactionWithFeeHandler) uint64 {
		return 50_000 + 1_500*uint64(len(tx.GetData()))
	}}
	gas, err := preprocess.NewGasComputation(fees, classifier, flags)
	require.NoError(t, err)
	sender, receiver, err := gas.ComputeGasProvidedByTx(0, 0, tx)
	require.NoError(t, err)
	return sender, receiver
}

// Subset, uniformity and gas: every payload shape, transaction shape and
// registry state.
func TestQualClaudeSixEPrimeClassificationSubsetAndUniformity(t *testing.T) {
	e := newQualSixEWorld(t)
	payloads := e.payloads(t)
	selected := map[string]int{}
	for _, p := range payloads {
		for _, s := range e.shapes() {
			tx := e.tx(p, s)
			inner := qualSixEClassify(e.inner, tx)
			unboundExecution, unboundStateFree := e.classifiers(t, nil)
			named := p.names
			isOriginal := false
			if function, _, _ := bytes.Cut(tx.Data, []byte{'@'}); len(function) > 0 {
				installed, err := e.container.Get(string(function))
				_, isOriginal = installed.(NativeOriginal)
				isOriginal = isOriginal && err == nil
			}
			// Before binding (construction only) every call naming an
			// installed original is its built-in on both classifications.
			if isOriginal {
				require.Equal(t, qualSixEBuiltIn, qualSixEClassify(unboundExecution, tx), p.label)
				require.Equal(t, qualSixEBuiltIn, qualSixEClassify(unboundStateFree, tx), p.label)
			} else {
				require.Equal(t, inner, qualSixEClassify(unboundExecution, tx), p.label)
				require.Equal(t, inner, qualSixEClassify(unboundStateFree, tx), p.label)
			}
			var stateFreeSeen *qualSixETypes
			var stateFreeGas [2]uint64
			for _, registry := range qualSixERegistries() {
				label := fmt.Sprintf("%s/%s/%s", p.label, s.label, registry.name)
				execution, stateFree := e.classifiers(t, e.selector(registry.classify))
				exec, free := qualSixEClassify(execution, tx), qualSixEClassify(stateFree, tx)

				// The state-free classification: the built-in exactly when
				// the payload of an installed original names a token.
				if isOriginal && named {
					require.Equal(t, qualSixEBuiltIn, free, label)
				} else {
					require.Equal(t, inner, free, label)
				}
				// Subset: execution is the built-in only where the
				// state-free classification is; otherwise the inner types.
				if exec == qualSixEBuiltIn && inner != qualSixEBuiltIn {
					require.Equal(t, qualSixEBuiltIn, free, "subset: %s", label)
					selected[registry.name]++
				} else {
					require.Equal(t, inner, exec, label)
				}
				// Execution's registry condition.
				if isOriginal && named {
					regulated := registry.name == "unresolved" || (registry.name == "ahead-registered" && p.token == qualSixERegistered)
					if regulated {
						require.Equal(t, qualSixEBuiltIn, exec, label)
					} else {
						require.Equal(t, inner, exec, "a call naming an unregistered token keeps upstream's types: %s", label)
					}
				}

				// Uniformity across the nodes' registry states.
				gasSender, gasReceiver := qualSixEGas(t, stateFree, e.flags, tx)
				if stateFreeSeen == nil {
					stateFreeSeen, stateFreeGas = &free, [2]uint64{gasSender, gasReceiver}
				} else {
					require.Equal(t, *stateFreeSeen, free, "state-free classification differs between nodes: %s", label)
					require.Equal(t, stateFreeGas, [2]uint64{gasSender, gasReceiver}, "state-free gas differs between nodes: %s", label)
				}
				// No refund hazard: the counted gas is never less than the
				// gas execution's own classification would count.
				execSender, execReceiver := qualSixEGas(t, execution, e.flags, tx)
				require.GreaterOrEqual(t, gasSender, execSender, label)
				require.GreaterOrEqual(t, gasReceiver, execReceiver, label)
			}
		}
	}
	// The corpus reaches the registry condition on every state.
	require.Positive(t, selected["ahead-registered"])
	require.Positive(t, selected["unresolved"])
	require.Zero(t, selected["behind-ordinary"], "no call is the built-in on a node whose registry holds no member")
	t.Logf("payloads=%d shapes=%d selected=%v", len(payloads), len(e.shapes()), selected)
}

// A carrier delivery keeps its option C classification on both, and a
// user-made result naming an original is not an original (only a
// user-signed transaction is).
func TestQualClaudeSixEPrimeResultsAreNotOriginals(t *testing.T) {
	e := newQualSixEWorld(t)
	body := e.supplyBody(t, qualSixERegistered)
	for _, registry := range qualSixERegistries() {
		execution, stateFree := e.classifiers(t, e.selector(registry.classify))
		result := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Repeat([]byte{0x44}, 32),
			RcvAddr: e.sender, Data: []byte(NativeInitialSupplyFunctionName + qualSixEArgs(body, []byte{0x0a})), CallType: vmData.DirectCall}
		inner := qualSixEClassify(e.inner, result)
		require.Equal(t, inner, qualSixEClassify(execution, result), registry.name)
		require.Equal(t, inner, qualSixEClassify(stateFree, result), registry.name)
	}
}

// V3 proposal verification (shardblockProposal.go VerifyBlockProposal ->
// baseProcess.go verifyGasLimit -> gasConsumption.AddOutgoingTransactions ->
// gasComputation.ComputeGasProvidedByTx -> the shard's classifier): three
// nodes whose execution has reached different blocks verify the same
// proposal. With the state-free classification (the installed one) they agree
// on every result; with the execution classification feeding the gas
// computation (option E as first specified) they disagree.
func TestQualClaudeSixEPrimeProposalGasVerificationIsUniform(t *testing.T) {
	e := newQualSixEWorld(t)
	supplyRegistered := qualSixEPayload{data: NativeInitialSupplyFunctionName + qualSixEArgs(e.supplyBody(t, qualSixERegistered), []byte{0x0a})}
	decisionRegistered := qualSixEPayload{data: NativeHolderEligibilityFunction + qualSixEArgs(e.decisionBody(t, HolderEligibilityDecision, qualSixERegistered), []byte{0x0a})}
	var hashes [][]byte
	var txs []data.TransactionHandler
	for i := 0; i < 12; i++ {
		p := supplyRegistered
		if i%2 == 1 {
			p = decisionRegistered
		}
		tx := e.tx(p, qualSixEShape{receiver: e.sender})
		if i%2 == 1 {
			tx.RcvAddr = bytes.Clone(e.other)
		}
		tx.Nonce, tx.GasLimit = uint64(i), 600_000
		hashes, txs = append(hashes, []byte(fmt.Sprintf("tx-%02d", i))), append(txs, tx)
	}
	verify := func(classifier process.TxTypeHandler) string {
		fees := &economicsmocks.EconomicsHandlerMock{
			ComputeGasLimitCalled:     func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + 1_500*uint64(len(tx.GetData())) },
			MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 4_000_000 }, MaxGasLimitPerMiniBlockCalled: func(uint32) uint64 { return 4_000_000 },
			MaxGasLimitPerTxCalled: func() uint64 { return 4_000_000 }, MaxGasLimitPerBlockForSafeCrossShardCalled: func() uint64 { return 4_000_000 },
		}
		gas, err := preprocess.NewGasComputation(fees, classifier, e.flags)
		require.NoError(t, err)
		consumption, err := processBlock.NewGasConsumption(processBlock.ArgsGasConsumption{EconomicsFee: fees,
			ShardCoordinator: e.w.setup.args.Coordinator, GasHandler: gas, BlockCapacityOverestimationFactor: 100,
			PercentDecreaseLimitsStep: 10, BlockSizeComputation: &testscommon.BlockSizeComputationStub{}, BlockTracker: &processMock.BlockTrackerMock{}})
		require.NoError(t, err)
		_, pending, err := consumption.AddIncomingMiniBlocks(nil, nil)
		require.NoError(t, err)
		added, pendingAdded, err := consumption.AddOutgoingTransactions(hashes, txs, false)
		require.NoError(t, err)
		return fmt.Sprintf("added=%d/%d pending=%d/%d total=%d", len(added), len(hashes), len(pendingAdded), pending, consumption.TotalGasConsumedInSelfShard())
	}
	results := map[string]string{}
	stateFreeResults := map[string]bool{}
	executionResults := map[string]bool{}
	for _, registry := range qualSixERegistries() {
		execution, stateFree := e.classifiers(t, e.selector(registry.classify))
		free, exec := verify(stateFree), verify(execution)
		results[registry.name] = "state-free " + free + "; execution " + exec
		stateFreeResults[free], executionResults[exec] = true, true
	}
	t.Logf("%v", results)
	require.Len(t, stateFreeResults, 1, "every node verifies the proposal identically: %v", results)
	require.Greater(t, len(executionResults), 1, "control: a registry-reading gas classification makes the nodes disagree: %v", results)
}

// The residual of option E', quantified on the real gas computation. A
// structurally valid record naming an unregistered token executes exactly as
// upstream classifies it, but the gas that the proposal limits and the
// execution result's GasUsed count for it comes from the state-free
// classification (the built-in). Every other call counts upstream's gas.
func TestQualClaudeSixEPrimeResidualGasAccounting(t *testing.T) {
	e := newQualSixEWorld(t)
	execution, stateFree := e.classifiers(t, e.selector(qualSixRegistered([]byte(qualSixERegistered))))
	fees := func(tx data.TransactionWithFeeHandler) uint64 { return 50_000 + 1_500*uint64(len(tx.GetData())) }
	ordinary := map[string]qualSixEPayload{}
	for _, p := range e.payloads(t) {
		if p.names && p.token == qualSixEOrdinary {
			ordinary[p.label] = p
		}
	}
	require.Len(t, ordinary, 3, "one ordinary-token record per original")
	for label, p := range ordinary {
		for _, s := range e.shapes() {
			tx := e.tx(p, s)
			inner := qualSixEClassify(e.inner, tx)
			require.Equal(t, inner, qualSixEClassify(execution, tx), "execution keeps upstream's types: %s/%s", label, s.label)
			upstreamSender, upstreamReceiver := qualSixEGas(t, e.inner, e.flags, tx)
			countedSender, countedReceiver := qualSixEGas(t, stateFree, e.flags, tx)
			move := fees(tx)
			switch {
			case inner.destination == process.MoveBalance:
				// A user receiver (direct or relayed v3): upstream counts
				// the move-balance gas, the block counts the full gas limit.
				require.Equal(t, [2]uint64{move, move}, [2]uint64{upstreamSender, upstreamReceiver}, label)
				require.Equal(t, [2]uint64{tx.GasLimit, tx.GasLimit}, [2]uint64{countedSender, countedReceiver}, label)
			default:
				// A contract receiver in this shard: both count the full
				// gas limit.
				require.Equal(t, [2]uint64{upstreamSender, upstreamReceiver}, [2]uint64{countedSender, countedReceiver}, "%s/%s", label, s.label)
			}
			t.Logf("%s/%s: inner=%v upstream gas=%d/%d counted=%d/%d", label, s.label, inner, upstreamSender, upstreamReceiver, countedSender, countedReceiver)
		}
	}
}
