package processing

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-21 / SP2-25 obligations R01.04-R07.04, regulated half, on the candidate
// only. The execution shard of qualCWNode is given what newShardBlockProcessor
// gives a DRWA deployment (blockProcessorCreator.go L229-232, L1569, L258):
// the shard registry chain installed into the built-in container before the
// VM factory (installDRWAShardRegistry), the built-in admission set in the
// hook arguments by createVMFactoryShard (setDRWABuiltInAdmission,
// drwaClassification.go L183-200) and the setup shard's header time. The
// token is made regulated by the production metachain registration
// (drwa.NewRegistryRegistration, through qualSP222Registration) whose
// registry delta is applied by the shard's own delta function. Nothing here
// adds a mechanism: the refusal observed is the existing admission
// (blockChainHook.go L625-628, nativeClassification.go L650-679).
//
// The admission is the classification of contract-originated built-ins (the
// WASM VM calls the hook's ProcessBuiltInFunction with the contract as caller)
// and of results received by a contract. A user-signed regulated transfer
// into a contract is the direct-holder original route of the transaction
// processor (shardProcess.go BuiltInFunctionCall selectors), which this
// harness does not install; no claim is made about it here.

type qualCWDRWA struct {
	handler process.DRWAClassificationHandler
}

func qualCWDRWAHooks() (qualCWHooks, *qualCWDRWA) {
	d := &qualCWDRWA{}
	return qualCWHooks{
		install: func(t *testing.T, pcf *processComponentsFactory, store *state.AccountsDB, builtIns vmcommon.BuiltInFunctionContainer) {
			pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
			records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
			pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{RecordBytes: 4096,
				Records: records, RetainedBytes: retainedBytes, NewRecordsPerEpoch: newRecordsPerEpoch}}
			require.True(t, pcf.isDRWADeployment())
			handler, err := pcf.installDRWAShardRegistry(store, builtIns)
			require.NoError(t, err)
			require.NotNil(t, handler)
			d.handler = handler
		},
		afterVM: func(t *testing.T, pcf *processComponentsFactory, hook *hooks.BlockChainHookImpl, store *state.AccountsDB) {
			require.NoError(t, pcf.bindDRWASetupShardTime(hook, store))
		},
		begin:     func(t *testing.T) { require.NoError(t, d.handler.BeginExecution()) },
		committed: func(t *testing.T) { require.NoError(t, d.handler.Committed()) },
	}, d
}

// qualCWDRWANode is the enforced node with the regulated token registered.
func qualCWDRWANode(t *testing.T) *qualCWShard {
	t.Helper()
	hk, _ := qualCWDRWAHooks()
	return qualCWRegister(t, qualCWNode(t, hk))
}

// qualCWRegister makes the regulated token a member of an enforced node's
// registry through the production registration and delta.
func qualCWRegister(t *testing.T, n *qualCWShard) *qualCWShard {
	t.Helper()
	require.Equal(t, qualSP222Fresh, qualCWRegulated)
	output, _ := qualSP222Registration(t)
	released := qualSP222Released(t, output, 0)
	require.Len(t, released, 1)
	require.Equal(t, drwa.RegistryDeltaFunctionName, released[0].Function)
	n.hk.begin(t)
	_, err := n.hook.ProcessBuiltInFunction(released[0])
	require.NoError(t, err)
	n.commit()
	classifier := n.pcf.drwaShardTokenClassifier()
	require.NotNil(t, classifier)
	regulated, err := classifier.ClassifyToken([]byte(qualCWRegulated))
	require.NoError(t, err)
	require.True(t, regulated, "the production registry projection classifies the registered token")
	for _, token := range []string{qualCWOrdinaryA, qualCWOrdinaryB} {
		regulated, err = classifier.ClassifyToken([]byte(token))
		require.NoError(t, err)
		require.False(t, regulated, token)
	}
	n.hk.begin(t)
	return n
}

// qualCWHookInput is the built-in call the composition reaches: the input the
// WASM VM gives the hook for a contract-originated call (caller the contract),
// or the input the processor gives it for a received result.
func qualCWHookInput(t *testing.T, n *qualCWShard, scenario qualCWScenario, token string) *vmcommon.ContractCallInput {
	t.Helper()
	var caller, recipient []byte
	var fields []string
	if scenario.result != nil {
		scr := scenario.result(n, token)
		caller, recipient = scr.SndAddr, scr.RcvAddr
		fields = strings.Split(string(scr.Data), "@")
	} else {
		parts := strings.Split(string(scenario.tx(n, token).Data), "@")
		decoded := make([][]byte, 0, len(parts)-1)
		for _, part := range parts[1:] {
			raw, err := hex.DecodeString(part)
			require.NoError(t, err)
			decoded = append(decoded, raw)
		}
		caller, recipient = bytes.Clone(n.c1), decoded[0]
		fields = []string{string(decoded[1])}
		for _, argument := range decoded[2:] {
			fields = append(fields, hex.EncodeToString(argument))
		}
	}
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0),
		GasProvided: 1_000_000}, RecipientAddr: bytes.Clone(recipient), Function: fields[0]}
	for _, field := range fields[1:] {
		raw, err := hex.DecodeString(field)
		require.NoError(t, err)
		input.Arguments = append(input.Arguments, raw)
	}
	require.Equal(t, scenario.Function, input.Function)
	return input
}

type qualCWBalances map[string]int64

func (n *qualCWShard) balances() qualCWBalances {
	all := qualCWBalances{}
	for _, address := range [][]byte{qualCWUser1, qualCWUser2, n.c1, n.c2} {
		for _, token := range []string{qualCWOrdinaryA, qualCWOrdinaryB, qualCWRegulated} {
			all[hex.EncodeToString(address)+"/"+token] = n.token(address, token)
		}
	}
	return all
}

// qualCWRefusalText is what reaches the actual caller of a refused
// composition: the admission's error.
var qualCWRefusalText = drwa.ErrRegulatedTokenOperation.Error()

// TestQualClaudeSP221225WasmRegulatedRefusal: every contract-originated or
// contract-received surface of the seven B3c families on the regulated token.
// (1) The existing admission refuses the exact built-in call before its first
// account read (no journal entry, nil output). (2) The transaction through
// the real WASM VM and processors carries the refusal to the actual caller
// (the transaction sender's signalError log, or the contract's own callback
// for the asynchronous call), emits no output transfer of the call, and
// leaves the committed root equal to a twin node to which only the sender's
// native nonce and fee were applied. (3) No regulated position moves to or
// from either contract.
func TestQualClaudeSP221225WasmRegulatedRefusal(t *testing.T) {
	for _, scenario := range qualCWScenarios() {
		scenario := scenario
		t.Run(strings.Join(scenario.Families, "_")+"/"+scenario.Name, func(t *testing.T) {
			a, twin := qualCWDRWANode(t), qualCWDRWANode(t)
			startA, err := a.store.RootHash()
			require.NoError(t, err)
			startTwin, err := twin.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, startA, startTwin, "identical pre-states")
			require.Equal(t, a.c1, twin.c1)
			before := a.balances()

			// (1) The admission, before the earliest dependent effect.
			input := qualCWHookInput(t, a, scenario, qualCWRegulated)
			output, err := a.hook.ProcessBuiltInFunction(input)
			require.ErrorIs(t, err, drwa.ErrRegulatedTokenOperation)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			require.Nil(t, output)
			require.Zero(t, a.store.JournalLen(), "no journal entry: nothing was written (the absence of any account read is TestQualClaudeSP221225WasmRefusalBeforeAnyAccountLoad)")
			noEffect, err := a.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, startA, noEffect)

			// (2) The composition through the WASM VM and the processors.
			nonceBefore := a.nonce(qualCWUser1)
			egldBefore := a.egld(qualCWUser1)
			step := scenario.run(a, qualCWRegulated)
			require.Empty(t, step.Err, "the refusal is a transaction outcome, never a block-level processing error")
			t.Logf("REGULATED_STEP %s code=%s results=%d logs=%d", scenario.Name, step.Code, len(step.Results), len(step.Logs))
			for _, line := range step.Logs {
				t.Logf("REGULATED_LOG %s %s", scenario.Name, qualCWReadableLog(line))
			}
			for _, result := range a.results {
				scr, isSCR := result.(*smartContractResult.SmartContractResult)
				require.True(t, isSCR)
				t.Logf("REGULATED_RESULT %s rcv=%x data=%q msg=%q", scenario.Name, scr.RcvAddr, scr.Data, scr.ReturnMessage)
				require.False(t, bytes.Equal(scr.RcvAddr, qualCWUser2), scenario.Name)
				require.False(t, bytes.Equal(scr.RcvAddr, a.c2), scenario.Name)
				require.False(t, bytes.Equal(scr.RcvAddr, a.c1), scenario.Name)
				if scenario.result != nil && bytes.Equal(scr.RcvAddr, core.ESDTSCAddress) {
					// The native return of a refused incoming transfer: the
					// value goes back to the result's sender with the
					// refusal as its return message (no position reaches
					// the contract).
					require.Contains(t, string(scr.ReturnMessage), qualCWRefusalText, scenario.Name)
					continue
				}
				// No output transfer of the refused call left the shard's
				// processor (createSmartContractResults, R01).
				require.False(t, bytes.HasPrefix(scr.Data, []byte(scenario.Function+"@")), "%s emitted %q", scenario.Name, scr.Data)
			}
			require.Equal(t, before, a.balances(), "(3) no position moved to or from a contract")
			regulated, err := a.pcf.drwaShardTokenClassifier().ClassifyToken([]byte(qualCWRegulated))
			require.NoError(t, err)
			require.True(t, regulated, "the registry projection is retained")

			switch {
			case scenario.result != nil:
				// A result received from the ESDT system contract: no
				// transaction sender on this shard; the refusal is returned
				// to the result's sender.
				require.NotEqual(t, vmcommon.Ok.String(), step.Code)
				require.True(t, qualCWRefusalReached(a, core.ESDTSCAddress), "the refusal reaches the result's sender")
				twin.hk.begin(t)
			case strings.HasPrefix(scenario.Name, "S04_"):
				// The asynchronous call: the contract is the actual caller of
				// the refused built-in; its callback receives the refusal and
				// the transaction itself completes.
				require.Equal(t, vmcommon.Ok.String(), step.Code)
				code, message := a.lastCallback(t)
				require.NotEqual(t, []byte{0}, code, "the callback reports a failed call")
				require.Contains(t, string(message), qualCWRefusalText, "the contract's callback receives the refusal")
				twin.hk.begin(t)
			default:
				require.NotEqual(t, vmcommon.Ok.String(), step.Code)
				require.True(t, qualCWRefusalReached(a, qualCWUser1), "the refusal reaches the transaction sender")
				twin.hk.begin(t)
			}
			if scenario.result == nil {
				require.Equal(t, nonceBefore+1, a.nonce(qualCWUser1), "the native nonce of the sender")
				fee := new(big.Int).Sub(egldBefore, a.egld(qualCWUser1))
				require.Positive(t, fee.Sign())
				require.LessOrEqual(t, fee.Uint64(), qualCWGasLimit*qualCWGasPrice)
				twin.applySender(t, nonceBefore+1, a.egld(qualCWUser1))
			} else {
				require.Equal(t, nonceBefore, a.nonce(qualCWUser1))
				require.Equal(t, egldBefore, a.egld(qualCWUser1))
			}
			twinRoot, err := twin.store.RootHash()
			require.NoError(t, err)
			if strings.HasPrefix(scenario.Name, "S04_") {
				// The contract's own native callback record is the one
				// difference: every other account equals the twin's and the
				// contract's nonce, balance and tokens are unchanged.
				for _, address := range [][]byte{qualCWUser1, qualCWUser2, a.c2, qualCWSystemAccount()} {
					require.Equal(t, twin.view(t, address), a.view(t, address), "%x", address)
				}
				contract, twinContract := a.view(t, a.c1), twin.view(t, a.c1)
				require.Equal(t, twinContract.Nonce, contract.Nonce)
				require.Equal(t, twinContract.Balance, contract.Balance)
				require.NotEqual(t, twinContract.DataRoot, contract.DataRoot, "the callback record")
			} else {
				require.Equal(t, step.Root, hex.EncodeToString(twinRoot), "(2) no canonical partial mutation: only the sender's native accounting differs")
			}
			twin.commit()
			if !strings.HasPrefix(scenario.Name, "S04_") {
				committedA, rootErr := a.store.RootHash()
				require.NoError(t, rootErr)
				committedTwin, rootErr := twin.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, committedA, committedTwin)
			}
			require.Zero(t, a.store.JournalLen())
		})
	}
}

func qualCWReadableLog(line string) string {
	parts := strings.Split(line, "|")
	topics := []string{}
	for _, topic := range strings.Split(parts[2], ",") {
		raw, _ := hex.DecodeString(topic)
		topics = append(topics, fmt.Sprintf("%q", raw))
	}
	return parts[0] + " " + strings.Join(topics, " ")
}

// qualCWRefusalReached: the admission's error is in a log addressed to the
// caller or in a result returned to it.
func qualCWRefusalReached(n *qualCWShard, caller []byte) bool {
	for _, entry := range n.logs {
		if len(entry.Topics) < 2 || !bytes.Equal(entry.Topics[0], caller) {
			continue
		}
		if strings.Contains(string(entry.Topics[1]), qualCWRefusalText) {
			return true
		}
	}
	for _, result := range n.results {
		scr, isSCR := result.(*smartContractResult.SmartContractResult)
		if isSCR && bytes.Equal(scr.RcvAddr, caller) && strings.Contains(string(scr.ReturnMessage), qualCWRefusalText) {
			return true
		}
	}
	return false
}

func (n *qualCWShard) egld(address []byte) *big.Int {
	n.t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(n.t, err)
	return account.(state.UserAccountHandler).GetBalance()
}

// lastCallback is what forwarder-raw recorded for its last callback: the
// result code and the first callback argument.
func (n *qualCWShard) lastCallback(t *testing.T) ([]byte, []byte) {
	t.Helper()
	machine, err := n.vms.Get(processFactory.WasmVirtualMachine)
	require.NoError(t, err)
	output, err := machine.RunSmartContractCall(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(n.c1),
		CallValue: big.NewInt(0), GasProvided: 10_000_000}, RecipientAddr: bytes.Clone(n.c1), Function: "callback_args"})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Len(t, output.ReturnData, 1, "one callback recorded")
	output, err = machine.RunSmartContractCall(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(n.c1),
		CallValue: big.NewInt(0), GasProvided: 10_000_000, Arguments: [][]byte{{1}}}, RecipientAddr: bytes.Clone(n.c1), Function: "callback_args_at_index"})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.GreaterOrEqual(t, len(output.ReturnData), 2)
	t.Logf("CALLBACK %q", output.ReturnData)
	return output.ReturnData[0], output.ReturnData[1]
}

// applySender gives the twin only the sender's native outcome.
func (n *qualCWShard) applySender(t *testing.T, nonce uint64, balance *big.Int) {
	t.Helper()
	account, err := n.store.LoadAccount(qualCWUser1)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.IncreaseNonce(nonce - user.GetNonce())
	require.NoError(t, user.SubFromBalance(new(big.Int).Sub(user.GetBalance(), balance)))
	require.NoError(t, n.store.SaveAccount(user))
}

// view is one account as a step observes it.
func (n *qualCWShard) view(t *testing.T, address []byte) qualCWAccount {
	t.Helper()
	account, err := n.store.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	return qualCWAccount{Address: hex.EncodeToString(address), Nonce: user.GetNonce(), Balance: user.GetBalance().String(),
		DataRoot: hex.EncodeToString(user.GetRootHash())}
}

// TestQualClaudeSP221225WasmOrdinaryDRWAEqualsNative: (4) the same ordinary
// compositions through the same contract on the enforced node with the
// registered member equal the node without DRWA in every return code, error,
// emitted result, log and account (nonce, balance, token balances, account
// data root). The committed root differs only by the registry member the
// enforced node holds in its system account; the node without DRWA is compared
// with upstream 5123176d1f by TestQualClaudeSP221225WasmOrdinaryPortable.
func TestQualClaudeSP221225WasmOrdinaryDRWAEqualsNative(t *testing.T) {
	native := qualCWNode(t, qualCWHooks{})
	enforced := qualCWDRWANode(t)
	expected := qualCWOrdinaryTranscript(t, native)
	actual := qualCWOrdinaryTranscript(t, enforced)
	require.Len(t, actual, len(expected))
	for i := range expected {
		expected[i].Root, actual[i].Root = "", ""
		require.Equal(t, expected[i], actual[i], expected[i].Name)
	}
	t.Logf("QUAL_CW_ENFORCED_ORDINARY_TRANSCRIPT_ROOTLESS=%s", qualCWJSON(t, actual))
}
