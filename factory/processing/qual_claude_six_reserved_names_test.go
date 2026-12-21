package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// Owner entry 331 ("Reserved names"), investigation only: which routes of the
// exact candidate claim each of the eight internal DRWA operation names, and
// what an ordinary user and an ordinary contract method of the same name get
// on a DRWA deployment compared with the same node built without DRWA (the
// upstream construction: the repository's WASM ordinary differential harness,
// qualCWNode, and the metachain pair of qualLanetP43MetaNode). Nothing here
// changes behaviour. The assertions pin today's outcomes so that any change of
// a route is visible; the transcript is logged for RESERVED_NAMES.md.

var qualSixReservedNames = []string{
	drwa.RegistryDeltaFunctionName, drwa.AdminEffectFunctionName, drwa.LifecycleSealFunctionName,
	drwa.SetupPhaseFunctionName, drwa.ActivationStateFunctionName, drwa.BootstrapStateFunctionName,
	drwa.EmergencyHeadCarrierFunction, drwa.RootNativeReplicaFunctionName,
}

// qualSixReservedWasm is a minimal ordinary WASM contract: an empty init and
// one public endpoint, named method, that finishes the int64 7. It imports
// only the ordinary EI function int64finish and exports its memory.
func qualSixReservedWasm(method string) []byte {
	leb := func(v int) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				out = append(out, b|0x80)
				continue
			}
			return append(out, b)
		}
	}
	name := func(s string) []byte { return append(leb(len(s)), s...) }
	section := func(id byte, body []byte) []byte { return append(append([]byte{id}, leb(len(body))...), body...) }
	module := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	// types: 0 = () -> (), 1 = (i64) -> ()
	module = append(module, section(1, []byte{0x02, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7e, 0x00})...)
	imports := append([]byte{0x01}, name("env")...)
	imports = append(imports, name("int64finish")...)
	module = append(module, section(2, append(imports, 0x00, 0x01))...)
	module = append(module, section(3, []byte{0x02, 0x00, 0x00})...)
	module = append(module, section(5, []byte{0x01, 0x00, 0x01})...)
	exports := []byte{0x03}
	exports = append(append(exports, name("init")...), 0x00, 0x01)
	exports = append(append(exports, name(method)...), 0x00, 0x02)
	exports = append(append(exports, name("memory")...), 0x02, 0x00)
	module = append(module, section(7, exports)...)
	initBody := []byte{0x02, 0x00, 0x0b}
	methodBody := []byte{0x06, 0x00, 0x42, 0x07, 0x10, 0x00, 0x0b}
	module = append(module, section(10, append(append([]byte{0x02}, initBody...), methodBody...))...)
	return module
}

// qualSixReservedRoute is what one node's built-in container and transaction
// classification say about one name.
type qualSixReservedRoute struct {
	Installed bool
	Active    bool
	// ToContract / ToUser / ToSelf are the (processing, relayed-inner) types of
	// an ordinary user transaction whose data is "<name>@00".
	ToContract, ToUser, ToSelf string
}

func qualSixReservedClassify(t *testing.T, builtIns vmcommon.BuiltInFunctionContainer, shards sharding.Coordinator,
	name string, contract, user, other []byte, deployedClassifier bool) qualSixReservedRoute {
	t.Helper()
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	nativeKinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, BuiltInFunctions: builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: qualLanetP43Flags(),
	})
	require.NoError(t, err)
	var kinds process.TxTypeHandler = nativeKinds
	if deployedClassifier {
		kinds, err = drwa.NewNativeCarrierTxTypes(nativeKinds, builtIns)
		require.NoError(t, err)
	}
	route := qualSixReservedRoute{}
	if function, getErr := builtIns.Get(name); getErr == nil {
		route.Installed, route.Active = true, function.IsActive()
	}
	of := func(receiver []byte) string {
		first, second, _ := kinds.ComputeTransactionType(&transaction.Transaction{SndAddr: user, RcvAddr: receiver,
			Value: big.NewInt(0), Data: []byte(name + "@00"), GasLimit: 1, GasPrice: 1})
		return first.String() + "/" + second.String()
	}
	route.ToContract, route.ToUser, route.ToSelf = of(contract), of(other), of(user)
	return route
}

// qualSixReservedDRWAHooks are the shard additions of a DRWA deployment as
// qualCWDRWAHooks gives them, with a complete validated limit set (the same
// values as the LANE-T P43 node), so that the shard also installs its
// bootstrap-state and activation-state calls (installDRWABootstrapState
// installs nothing when FieldBytes, RoleBytes and Members are all zero).
func qualSixReservedDRWAHooks() qualCWHooks {
	hk, d := qualCWDRWAHooks()
	install := hk.install
	hk.install = func(t *testing.T, pcf *processComponentsFactory, store *state.AccountsDB, builtIns vmcommon.BuiltInFunctionContainer) {
		pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
		records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
		pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{RecordBytes: 4096,
			FieldBytes: 2048, RoleBytes: 64, Members: 8, AggregateBytes: 1 << 16, Records: records, RetainedBytes: retainedBytes,
			NewRecordsPerEpoch: newRecordsPerEpoch}}
		require.True(t, pcf.isDRWADeployment())
		handler, err := pcf.installDRWAShardRegistry(store, builtIns)
		require.NoError(t, err)
		require.NotNil(t, handler)
		d.handler = handler
	}
	_ = install
	// As newShardBlockProcessor gives a DRWA deployment (option C,
	// drwaNativeCarrierTxTypes): the shard's processors classify through the
	// native-carrier classifier over the same built-in container.
	hk.scProcessor = func(t *testing.T, n *qualCWShard, args scrCommon.ArgsNewSmartContractProcessor) process.SmartContractProcessorFacade {
		wrapped, err := drwa.NewNativeCarrierTxTypes(args.TxTypeHandler, n.builtIns)
		require.NoError(t, err)
		args.TxTypeHandler = wrapped
		contracts, err := processorV2.NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		return contracts
	}
	hk.txArgs = func(t *testing.T, n *qualCWShard, args *nativeValidation.ArgsNewTxProcessor) {
		wrapped, err := drwa.NewNativeCarrierTxTypes(args.TxTypeHandler, n.builtIns)
		require.NoError(t, err)
		args.TxTypeHandler = wrapped
	}
	return hk
}

// qualSixReservedAt moves a node to the given header epoch.
func qualSixReservedAt(t *testing.T, n *qualCWShard, epoch uint32) {
	t.Helper()
	header := &block.Header{Epoch: epoch, Round: 440 + uint64(epoch), Nonce: 5 + uint64(epoch)}
	n.epochs.CheckEpoch(header)
	require.NoError(t, n.hook.SetCurrentHeader(header))
}

// qualSixReservedOutcome is one step on one node, reduced to what an ordinary
// user observes: code, error, emitted results and logs, and the accounts.
type qualSixReservedOutcome struct {
	Code, Err string
	Results   int
	Returned  []string
	Logs      []string
	Caller    string
	Other     string
	Contract  string
}

func qualSixReservedObserve(t *testing.T, n *qualCWShard, step qualCWStep, contract []byte) qualSixReservedOutcome {
	t.Helper()
	out := qualSixReservedOutcome{Code: step.Code, Err: step.Err, Results: len(n.results), Logs: step.Logs}
	for _, result := range n.results {
		if scr, ok := result.(*smartContractResult.SmartContractResult); ok {
			out.Returned = append(out.Returned, string(scr.Data)+"|value="+scr.Value.String())
		}
	}
	for _, account := range step.Accounts {
		view := account.Balance + "/" + hex.EncodeToString([]byte{byte(account.Nonce)})
		switch account.Address {
		case hex.EncodeToString(qualCWUser1):
			out.Caller = view
		case hex.EncodeToString(qualCWUser2):
			out.Other = view
		}
	}
	if len(contract) != 0 {
		account, err := n.store.LoadAccount(contract)
		require.NoError(t, err)
		out.Contract = hex.EncodeToString(account.(state.UserAccountHandler).GetCodeHash())
	}
	return out
}

// qualSixReservedDeploy deploys the one-method contract named after name and
// returns the step and the contract address.
func qualSixReservedDeploy(t *testing.T, n *qualCWShard, name string) (qualCWStep, []byte) {
	t.Helper()
	nonce := n.nonce(qualCWUser1)
	address, err := n.hook.NewAddress(qualCWUser1, nonce, processFactory.WasmVirtualMachine)
	require.NoError(t, err)
	step := n.execute("deploy/"+name, &transaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualCWUser1,
		RcvAddr: make([]byte, 32), GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit, Version: 1,
		Data: []byte(hex.EncodeToString(qualSixReservedWasm(name)) + "@" + hex.EncodeToString(processFactory.WasmVirtualMachine) + "@0506")})
	return step, address
}

// qualSixReservedPlace writes the same contract's code under a contract
// address directly (a synthetic placement used only where the DRWA node
// refuses the deployment, to observe the call route on its own).
func qualSixReservedPlace(t *testing.T, n *qualCWShard, name string, address []byte) {
	t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	code := qualSixReservedWasm(name)
	user.SetCode(code)
	user.SetCodeMetadata([]byte{0x05, 0x06})
	user.SetOwnerAddress(qualCWUser1)
	require.NoError(t, n.store.SaveAccount(user))
	n.commit()
}

type qualSixReservedRow struct {
	Epoch                        uint32
	Name                         string
	PlainRoute, DeployedRoute    qualSixReservedRoute
	PlainDeploy, DeployedDeploy  qualSixReservedOutcome
	PlainCall, DeployedCall      qualSixReservedOutcome
	DeployedCallPlaced           bool
	PlainMemo, DeployedMemo      qualSixReservedOutcome
	PlainSelf, DeployedSelf      qualSixReservedOutcome
	PlainResult, DeployedResult  qualSixReservedOutcome
	DeployedCallSafe, MemoSafe   bool
	SelfSafe, ResultSafe         bool
	DeployEqual, CallEqual       bool
	MemoEqual, SelfEqual         bool
	ResultEqual                  bool
	DeployedCallPlacedRootEquals bool
}

func qualSixReservedSame(a, b qualSixReservedOutcome) bool {
	return a.Code == b.Code && a.Err == b.Err && a.Results == b.Results && strings.Join(a.Returned, ";") == strings.Join(b.Returned, ";") &&
		strings.Join(a.Logs, ";") == strings.Join(b.Logs, ";") && a.Caller == b.Caller && a.Other == b.Other && a.Contract == b.Contract
}

// qualSixReservedRun runs every ordinary step of one name on one node.
func qualSixReservedRun(t *testing.T, n *qualCWShard, name string, deployed bool, row *qualSixReservedRow) {
	t.Helper()
	shards := n.pcf.bootstrapComponents.ShardCoordinator()
	step, contract := qualSixReservedDeploy(t, n, name)
	deploy := qualSixReservedObserve(t, n, step, contract)
	placed := false
	if step.Code != vmcommon.Ok.String() {
		qualSixReservedPlace(t, n, name, contract)
		placed = true
	}
	route := qualSixReservedClassify(t, n.builtIns, shards, name, contract, qualCWUser1, qualCWUser2, deployed)
	call := qualSixReservedObserve(t, n, n.execute("call/"+name, &transaction.Transaction{Nonce: n.nonce(qualCWUser1),
		Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: contract, GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit,
		Version: 1, Data: []byte(name)}), contract)
	memo := qualSixReservedObserve(t, n, n.execute("memo/"+name, &transaction.Transaction{Nonce: n.nonce(qualCWUser1),
		Value: big.NewInt(3), SndAddr: qualCWUser1, RcvAddr: qualCWUser2, GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit,
		Version: 1, Data: []byte(name)}), nil)
	self := qualSixReservedObserve(t, n, n.execute("self/"+name, &transaction.Transaction{Nonce: n.nonce(qualCWUser1),
		Value: big.NewInt(0), SndAddr: qualCWUser1, RcvAddr: qualCWUser1, GasPrice: qualCWGasPrice, GasLimit: qualCWGasLimit,
		Version: 1, Data: []byte(name + "@00@00@00")}), nil)
	// A cross-shard result whose sender is an ordinary contract of shard 1
	// (not the metachain ESDT system contract) carrying the name to an
	// ordinary user of this shard.
	remote := bytes.Repeat([]byte{0x33}, 32)
	coordinatorMock := shards.(*testscommon.ShardsCoordinatorMock)
	compute := coordinatorMock.ComputeIdCalled
	coordinatorMock.ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, remote) {
			return 1
		}
		return compute(address)
	}
	result := qualSixReservedObserve(t, n, n.executeResult("result/"+name, &smartContractResult.SmartContractResult{
		Nonce: 0, Value: big.NewInt(0), SndAddr: remote, RcvAddr: bytes.Clone(qualCWUser2),
		Data: []byte(name + "@00@00@00"), PrevTxHash: bytes.Repeat([]byte{7}, 32), OriginalTxHash: bytes.Repeat([]byte{8}, 32),
		GasLimit: 0, GasPrice: qualCWGasPrice, CallType: 0, OriginalSender: bytes.Clone(qualCWUser1)}), nil)
	if deployed {
		row.DeployedRoute, row.DeployedDeploy, row.DeployedCall, row.DeployedCallPlaced = route, deploy, call, placed
		row.DeployedMemo, row.DeployedSelf, row.DeployedResult = memo, self, result
		return
	}
	require.False(t, placed, "%s: the node without DRWA deploys the ordinary contract", name)
	row.PlainRoute, row.PlainDeploy, row.PlainCall = route, deploy, call
	row.PlainMemo, row.PlainSelf, row.PlainResult = memo, self, result
}

// qualSixReservedSafe: no error reaches the block processor (an error from
// ProcessTransaction / ProcessSmartContractResult aborts the block), and the
// outcome is an ordinary code.
func qualSixReservedSafe(o qualSixReservedOutcome) bool {
	return o.Err == "" || o.Code != ""
}

// qualSixReservedEpochs: one epoch before the DRWA activation epoch of the
// candidate overlay (qualS1OverlayCandidate(t, 12)) and the activation epoch.
var qualSixReservedEpochs = []uint32{11, 12}

func qualSixReservedRows(t *testing.T) []qualSixReservedRow {
	t.Helper()
	var rows []qualSixReservedRow
	for _, epoch := range qualSixReservedEpochs {
		for _, name := range qualSixReservedNames {
			row := qualSixReservedRow{Name: name, Epoch: epoch}
			plain := qualCWNode(t, qualCWHooks{})
			deployed := qualCWNode(t, qualSixReservedDRWAHooks())
			qualSixReservedAt(t, plain, epoch)
			qualSixReservedAt(t, deployed, epoch)
			qualSixReservedRun(t, plain, name, false, &row)
			qualSixReservedRun(t, deployed, name, true, &row)
			row.DeployEqual = qualSixReservedSame(row.PlainDeploy, row.DeployedDeploy)
			row.CallEqual = qualSixReservedSame(row.PlainCall, row.DeployedCall)
			row.MemoEqual = qualSixReservedSame(row.PlainMemo, row.DeployedMemo)
			row.SelfEqual = qualSixReservedSame(row.PlainSelf, row.DeployedSelf)
			row.ResultEqual = qualSixReservedSame(row.PlainResult, row.DeployedResult)
			rows = append(rows, row)
		}
	}
	return rows
}

func TestQualSixReservedNamesShard(t *testing.T) {
	rows := qualSixReservedRows(t)
	t.Logf("QUAL_SIX_RESERVED_SHARD=%s", qualCWJSON(t, rows))
	for _, row := range rows {
		label := row.Name + "@" + string(rune('0'+row.Epoch/10)) + string(rune('0'+row.Epoch%10))
		// The node without DRWA: the upstream construction. The ordinary
		// contract deploys and its method of the same name returns 7.
		require.False(t, row.PlainRoute.Installed, label)
		require.Equal(t, "SCInvoking/SCInvoking", row.PlainRoute.ToContract, label)
		require.Equal(t, "MoveBalance/MoveBalance", row.PlainRoute.ToUser, label)
		require.Equal(t, vmcommon.Ok.String(), row.PlainDeploy.Code, label)
		require.Equal(t, vmcommon.Ok.String(), row.PlainCall.Code, label)
		require.Contains(t, strings.Join(row.PlainCall.Logs, ";"), hex.EncodeToString([]byte("@6f6b@07")), label)
		require.Equal(t, vmcommon.Ok.String(), row.PlainMemo.Code, label)
		// Every step on the DRWA node ends without an error reaching the
		// block processor: no route aborts block processing.
		for _, o := range []qualSixReservedOutcome{row.DeployedDeploy, row.DeployedCall, row.DeployedMemo, row.DeployedSelf, row.DeployedResult} {
			require.NotEmpty(t, o.Code, label)
		}
		installed := qualSixReservedInstalledOnShard[row.Name]
		require.Equal(t, installed, row.DeployedRoute.Installed, label)
		if !installed {
			// A name the shard does not install: the DRWA node equals the node
			// without DRWA on every step.
			require.True(t, row.DeployEqual && row.CallEqual && row.MemoEqual && row.SelfEqual && row.ResultEqual, label)
			continue
		}
		// Option C (owner entry 331): an installed carrier stays in the
		// container but is off the user-callable built-in surface. Every
		// ordinary route classifies its name as on the node without DRWA, and
		// every step equals the node without DRWA: the contract deploys, its
		// method of that name runs, the transfer with that data moves its
		// value, the unauthorised call and the ordinary contract's result end
		// as upstream does.
		require.False(t, row.DeployedRoute.Active, label)
		require.Equal(t, row.PlainRoute.ToContract, row.DeployedRoute.ToContract, label)
		require.Equal(t, row.PlainRoute.ToUser, row.DeployedRoute.ToUser, label)
		require.Equal(t, row.PlainRoute.ToSelf, row.DeployedRoute.ToSelf, label)
		require.False(t, row.DeployedCallPlaced, label)
		require.True(t, row.DeployEqual && row.CallEqual && row.MemoEqual && row.SelfEqual && row.ResultEqual, label)
	}
}

// qualSixReservedRefusal is each shard carrier's own refusal of a call that
// is not its authenticated delivery (the error each function returns).
var qualSixReservedRefusal = map[string]string{
	drwa.RegistryDeltaFunctionName:   drwa.ErrInvalidRegistryDelta.Error(),
	drwa.AdminEffectFunctionName:     "invalid DRWA admin effect",
	drwa.LifecycleSealFunctionName:   "invalid DRWA lifecycle seal",
	drwa.SetupPhaseFunctionName:      "invalid DRWA setup phase on this shard",
	drwa.ActivationStateFunctionName: "DRWA activation state refused",
	drwa.BootstrapStateFunctionName:  "invalid DRWA bootstrap state",
}

// qualSixReservedInstalledOnShard is what the default DRWA shard
// construction (installDRWAShardRegistry with a complete limit set) installs.
// The root replica carrier is installed only when a selected carrier is
// attached (AttachDRWARootReplicaCarrier, no production caller), and the
// emergency head only with selected emergency sources.
var qualSixReservedInstalledOnShard = map[string]bool{
	drwa.RegistryDeltaFunctionName: true, drwa.AdminEffectFunctionName: true, drwa.LifecycleSealFunctionName: true,
	drwa.SetupPhaseFunctionName: true, drwa.ActivationStateFunctionName: true, drwa.BootstrapStateFunctionName: true,
}

func qualSixSortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

var _ = process.BuiltInFunctionCall

// qualSixReservedMetaRow is one name on the metachain pair. Ordinary user
// contracts do not exist on the metachain; what an ordinary user can do there
// is send a transaction to a system contract, here the ESDT system contract.
type qualSixReservedMetaRow struct {
	Name                      string
	PlainRoute, DeployedRoute qualSixReservedRoute
	PlainCode, DeployedCode   string
	PlainErr, DeployedErr     string
	PlainResults, DeployedRes []string
	PlainLogs, DeployedLogs   []string
	PlainRoot, DeployedRoot   string
	Equal                     bool
}

func qualSixReservedMetaRun(t *testing.T, deployment bool, name string) (qualSixReservedRoute, string, string, []string, []string, string) {
	t.Helper()
	node := qualLanetP43MetaNode(t, deployment)
	if deployment {
		require.NoError(t, node.owner.BeginExecution())
	}
	builtIns, found := qualLanetP43BuiltIns[node.pcf]
	require.True(t, found)
	shards, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	user := bytes.Repeat([]byte{1}, 32)
	route := qualSixReservedClassify(t, builtIns, shards, name, bytes.Clone(core.ESDTSCAddress), user, bytes.Repeat([]byte{2}, 32), deployment)
	processTx, recorder := qualLanetP43MetaTxs(t, node)
	code, processErr := processTx(qualLanetP43TxOf(qualSP225ESDTCall(name, []byte{0}, []byte{0}, []byte{0}), 0))
	errText := ""
	if processErr != nil {
		errText = processErr.Error()
	}
	var results, logs []string
	codec := &marshal.GogoProtoMarshalizer{}
	for _, result := range recorder.results {
		raw, marshalErr := codec.Marshal(result)
		require.NoError(t, marshalErr)
		results = append(results, hex.EncodeToString(raw))
	}
	for _, entry := range recorder.logs {
		logs = append(logs, string(entry.Identifier)+"|"+hex.EncodeToString(bytes.Join(entry.Topics, []byte{0}))+"|"+
			hex.EncodeToString(bytes.Join(entry.Data, []byte{0})))
	}
	root, err := node.user.RootHash()
	require.NoError(t, err)
	return route, code.String(), errText, results, logs, hex.EncodeToString(root)
}

// qualSixReservedInstalledOnMeta is the metachain catalogue
// (MetachainCarrierFunctionNames, installed on every DRWA metachain node) plus
// the emergency name only with selected emergency sources.
var qualSixReservedInstalledOnMeta = map[string]bool{
	drwa.RegistryDeltaFunctionName: true, drwa.AdminEffectFunctionName: true, drwa.LifecycleSealFunctionName: true,
	drwa.SetupPhaseFunctionName: true, drwa.ActivationStateFunctionName: true, drwa.BootstrapStateFunctionName: true,
	drwa.RootNativeReplicaFunctionName: true,
}

func TestQualSixReservedNamesMeta(t *testing.T) {
	var rows []qualSixReservedMetaRow
	for _, name := range qualSixReservedNames {
		row := qualSixReservedMetaRow{Name: name}
		row.PlainRoute, row.PlainCode, row.PlainErr, row.PlainResults, row.PlainLogs, row.PlainRoot = qualSixReservedMetaRun(t, false, name)
		row.DeployedRoute, row.DeployedCode, row.DeployedErr, row.DeployedRes, row.DeployedLogs, row.DeployedRoot = qualSixReservedMetaRun(t, true, name)
		row.Equal = row.PlainCode == row.DeployedCode && row.PlainErr == row.DeployedErr &&
			strings.Join(row.PlainResults, ";") == strings.Join(row.DeployedRes, ";") &&
			strings.Join(row.PlainLogs, ";") == strings.Join(row.DeployedLogs, ";")
		rows = append(rows, row)
	}
	t.Logf("QUAL_SIX_RESERVED_META=%s", qualCWJSON(t, rows))
	for _, row := range rows {
		require.False(t, row.PlainRoute.Installed, row.Name)
		require.Equal(t, "SCInvoking/SCInvoking", row.PlainRoute.ToContract, row.Name)
		require.Equal(t, qualSixReservedInstalledOnMeta[row.Name], row.DeployedRoute.Installed, row.Name)
		require.Empty(t, row.DeployedErr, "%s: no error reaches the metachain block processor", row.Name)
		// The metachain transaction processor sends a built-in call to the
		// system VM exactly as an ordinary call (metaProcess.go ESDTFlag
		// branch): the ESDT system contract's own answer, results, logs and
		// root equal the node without DRWA.
		require.True(t, row.Equal, row.Name)
		require.Equal(t, row.PlainRoot, row.DeployedRoot, row.Name)
		require.Equal(t, vmcommon.UserError.String(), row.DeployedCode, row.Name)
		if row.DeployedRoute.Installed {
			require.Equal(t, "BuiltInFunctionCall/BuiltInFunctionCall", row.DeployedRoute.ToContract, row.Name)
		}
	}
}

// qualSixReservedDeltaResult is the metachain registration's registry delta
// for execution shard 0, as the smart-contract result the shard receives.
func qualSixReservedDeltaResult(t *testing.T) *smartContractResult.SmartContractResult {
	t.Helper()
	output, _ := qualSP222Registration(t)
	for _, account := range output.OutputAccounts {
		if !vmcommon.IsSystemAccountAddress(account.Address) || account.Address[len(account.Address)-1] != 0 {
			continue
		}
		for _, transfer := range account.OutputTransfers {
			if !strings.HasPrefix(string(transfer.Data), drwa.RegistryDeltaFunctionName+"@") {
				continue
			}
			value := big.NewInt(0)
			if transfer.Value != nil {
				value = new(big.Int).Set(transfer.Value)
			}
			return &smartContractResult.SmartContractResult{Nonce: 0, Value: value, SndAddr: bytes.Clone(core.ESDTSCAddress),
				RcvAddr: bytes.Clone(account.Address), Data: bytes.Clone(transfer.Data), GasLimit: transfer.GasLimit, GasPrice: qualCWGasPrice,
				CallType: transfer.CallType, PrevTxHash: bytes.Repeat([]byte{7}, 32), OriginalTxHash: bytes.Repeat([]byte{8}, 32),
				OriginalSender: bytes.Clone(qualCWUser1)}
		}
	}
	require.Fail(t, "no registry delta for shard 0")
	return nil
}

// Option C: the real internal caller still reaches its carrier. The native
// delivery (metachain ESDT system contract, asynchronous call) is classified
// as the carrier's built-in call by the shard's native-carrier classifier and
// applies the registry member; an identical result from any other sender, or
// as a direct call, keeps the native classification. A native-shaped delivery
// the carrier refuses ends as a user error without an error to the block
// processor, with the carrier's own refusal: the carrier is reached only
// through this route.
func TestQualSixReservedNamesNativeDelivery(t *testing.T) {
	n := qualCWNode(t, qualSixReservedDRWAHooks())
	n.hk.begin(t)
	delta := qualSixReservedDeltaResult(t)
	shards := n.pcf.bootstrapComponents.ShardCoordinator()
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	native, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, BuiltInFunctions: n.builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: qualLanetP43Flags(),
	})
	require.NoError(t, err)
	kinds, err := drwa.NewNativeCarrierTxTypes(native, n.builtIns)
	require.NoError(t, err)
	first, second, _ := kinds.ComputeTransactionType(delta)
	require.Equal(t, process.BuiltInFunctionCall, first)
	require.Equal(t, process.BuiltInFunctionCall, second)
	for label, variant := range map[string]func(*smartContractResult.SmartContractResult){
		"ordinary sender": func(scr *smartContractResult.SmartContractResult) { scr.SndAddr = bytes.Repeat([]byte{0x33}, 32) },
		"direct call":     func(scr *smartContractResult.SmartContractResult) { scr.CallType = 0 },
	} {
		copied := *delta
		variant(&copied)
		wantFirst, wantSecond, _ := native.ComputeTransactionType(&copied)
		gotFirst, gotSecond, _ := kinds.ComputeTransactionType(&copied)
		require.Equal(t, wantFirst, gotFirst, label)
		require.Equal(t, wantSecond, gotSecond, label)
		require.NotEqual(t, process.BuiltInFunctionCall, gotFirst, label)
	}

	// The full native delivery (the metachain's own result, with the
	// processor's asynchronous arguments) reaching and applying the carrier is
	// TestQualLanetCarrierE2ERegistryDelta and the carrier suites in
	// process/drwa, which run through the same classifier.
	for name, refusal := range qualSixReservedRefusal {
		before := n.observe("before/"+name, vmcommon.Ok, nil)
		refused := n.executeResult("native/refused/"+name, &smartContractResult.SmartContractResult{Nonce: 0, Value: big.NewInt(0),
			SndAddr: bytes.Clone(core.ESDTSCAddress), RcvAddr: qualCWSystemAccount(), Data: []byte(name + "@00@00@00"),
			GasLimit: 1_000_000, GasPrice: qualCWGasPrice, CallType: 1, PrevTxHash: bytes.Repeat([]byte{7}, 32),
			OriginalTxHash: bytes.Repeat([]byte{9}, 32), OriginalSender: bytes.Clone(qualCWUser1)})
		require.Equal(t, vmcommon.UserError.String(), refused.Code, name)
		require.Empty(t, refused.Err, "%s: no error reaches the block processor", name)
		require.Contains(t, strings.Join(refused.Logs, ";"), hex.EncodeToString([]byte(refusal)), name)
		require.Equal(t, before.Accounts, refused.Accounts, "%s: the refused delivery changes no ordinary account", name)
	}
}

// The production installation (newShardBlockProcessor through
// drwaNativeCarrierTxTypes): a node without DRWA keeps its own classifier
// object; a DRWA deployment's shard classifies the native carrier delivery as
// the carrier's built-in call, and its user-callable surface as natively.
func TestQualSixReservedNamesShardInstallation(t *testing.T) {
	plain := qualCWNode(t, qualCWHooks{})
	shards := plain.pcf.bootstrapComponents.ShardCoordinator()
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	nativeOf := func(builtIns vmcommon.BuiltInFunctionContainer) process.TxTypeHandler {
		native, typeErr := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
			PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards, BuiltInFunctions: builtIns,
			ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: esdtParser, EnableEpochsHandler: qualLanetP43Flags(),
		})
		require.NoError(t, typeErr)
		return native
	}
	native := nativeOf(plain.builtIns)
	same, err := plain.pcf.drwaNativeCarrierTxTypes(native, plain.builtIns)
	require.NoError(t, err)
	require.True(t, same == native, "a node without DRWA keeps its own classifier")

	deployed := qualCWNode(t, qualSixReservedDRWAHooks())
	installed, err := deployed.pcf.drwaNativeCarrierTxTypes(nativeOf(deployed.builtIns), deployed.builtIns)
	require.NoError(t, err)
	delivery := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: qualCWSystemAccount(), Data: []byte(drwa.RegistryDeltaFunctionName + "@00@00@00"), CallType: 1}
	first, second, _ := installed.ComputeTransactionType(delivery)
	require.Equal(t, process.BuiltInFunctionCall, first)
	require.Equal(t, process.BuiltInFunctionCall, second)
	user := &transaction.Transaction{SndAddr: qualCWUser1, RcvAddr: qualCWUser2, Value: big.NewInt(1),
		Data: []byte(drwa.RegistryDeltaFunctionName), GasLimit: 1, GasPrice: 1}
	first, second, _ = installed.ComputeTransactionType(user)
	require.Equal(t, process.MoveBalance, first)
	require.Equal(t, process.MoveBalance, second)
}

// Owner entry 331, option C: the API classifier. The managed process
// components of a DRWA execution shard wrap the API's classifier over the
// shard's processing container, so the API labels a native carrier delivery
// as execution does; any other node keeps the API classifier unchanged.
func TestQualSixReservedNamesAPIClassifier(t *testing.T) {
	deployed := qualCWNode(t, qualSixReservedDRWAHooks())
	shards := deployed.pcf.bootstrapComponents.ShardCoordinator()
	esdtParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	apiOwn := func() process.TxTypeHandler {
		// The API resolver's own container holds no DRWA carrier.
		own, typeErr := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
			PubkeyConverter: testscommon.NewPubkeyConverterMock(32), ShardCoordinator: shards,
			BuiltInFunctions: vmBuiltinsForAPI(), ArgumentParser: parsers.NewCallArgsParser(),
			ESDTTransferParser: esdtParser, EnableEpochsHandler: qualLanetP43Flags(),
		})
		require.NoError(t, typeErr)
		return own
	}
	delivery := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: bytes.Clone(core.ESDTSCAddress),
		RcvAddr: qualCWSystemAccount(), Data: []byte(drwa.RegistryDeltaFunctionName + "@00@00@00"), CallType: 1}

	// The shard construction retains its processing container.
	stateFree, err := deployed.pcf.drwaNativeCarrierTxTypes(apiOwn(), deployed.builtIns)
	require.NoError(t, err)
	shardTypes := deployed.pcf.drwaNativeCarrierTypes
	require.NotNil(t, shardTypes, "the shard construction retains its execution classifier")
	require.True(t, deployed.pcf.drwaExecutionTxTypes(stateFree) == shardTypes, "the processors get the retained execution classifier")
	require.False(t, stateFree == shardTypes, "gas and verification get the state-free classifier")

	own := apiOwn()
	first, _, _ := own.ComputeTransactionType(delivery)
	require.NotEqual(t, process.BuiltInFunctionCall, first, "without the wrapper the API mislabels the native delivery")

	managed := &managedProcessComponents{processComponents: &processComponents{drwaNativeCarrierTypes: shardTypes}}
	labels, err := managed.DRWANativeCarrierTxTypes(own)
	require.NoError(t, err)
	first, second, _ := labels.ComputeTransactionType(delivery)
	require.Equal(t, process.BuiltInFunctionCall, first)
	require.Equal(t, process.BuiltInFunctionCall, second)
	user := &transaction.Transaction{SndAddr: qualCWUser1, RcvAddr: qualCWUser2, Value: big.NewInt(1),
		Data: []byte(drwa.RegistryDeltaFunctionName), GasLimit: 1, GasPrice: 1}
	wantFirst, wantSecond, _ := own.ComputeTransactionType(user)
	first, second, _ = labels.ComputeTransactionType(user)
	require.Equal(t, wantFirst, first)
	require.Equal(t, wantSecond, second)

	for label, components := range map[string]*managedProcessComponents{
		"node without DRWA or metachain": {processComponents: &processComponents{}},
		"components not created":         {},
	} {
		same, sameErr := components.DRWANativeCarrierTxTypes(own)
		require.NoError(t, sameErr, label)
		require.True(t, same == own, label)
	}
	var none *managedProcessComponents
	same, err := none.DRWANativeCarrierTxTypes(own)
	require.NoError(t, err)
	require.True(t, same == own)
}

func vmBuiltinsForAPI() vmcommon.BuiltInFunctionContainer {
	return vmBuiltins.NewBuiltInFunctionContainer()
}
