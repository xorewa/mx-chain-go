package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A contract on a shard can name a DRWA built-in function: the WASM host
// passes the name to the hook, and the hook's admission admits these names
// because the function authenticates its own sender. Above that call stands
// the WASM host's panic handler, so the function's first statement - the
// caller, the call type and the recipient - is what keeps a contract away
// from the function's writes.
//
// For four shard functions - the activation state (activationState.go, the
// first statement of ProcessBuiltinFunction), the bootstrap state
// (bootstrapState.go, the same), the lifecycle seal (lifecycleSeal.go, the
// same) and the registry delta (shardRegistry.go, the same) - a call that is
// otherwise the valid one,
// made by a CONTRACT address, under each call type a contract's execution can
// produce, and with the valid caller under every call type but the one the
// carrier uses: refused with the function's own error, no output, and the
// shard's store exactly as before - the same root and no journal entry.
// The valid call is applied afterwards, so the refusals are the caller's and
// the call type's and not another defect of the call.
func TestQualSP238ShardFunctionsRefuseAContractCallerBeforeAnyWrite(t *testing.T) {
	contract := make([]byte, 32)
	copy(contract[8:], bytes.Repeat([]byte{7}, 24)) // eight leading zero bytes: a contract address
	contract[9] = 5                                 // the WASM VM's type
	require.True(t, core.IsSmartContractAddress(contract))
	callTypes := map[string]vmData.CallType{"a direct call": vmData.DirectCall, "an asynchronous call": vmData.AsynchronousCall,
		"a callback": vmData.AsynchronousCallBack, "an ESDT transfer and execute": vmData.ESDTTransferAndExecute, "an execute on destination": vmData.ExecOnDestByCaller}
	type function struct {
		name    string
		failure error
		store   interface {
			RootHash() ([]byte, error)
			JournalLen() int
		}
		good func() *vmcommon.ContractCallInput
		run  func(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error)
	}
	var functions []function

	// The activation state on shard 0 of the replicated world.
	r := sp238ReplicatedNew(t, true)
	sent := &vmcommon.VMOutput{}
	_, err := r.origin.Replicate(sent, r.e.token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	_, activationArguments := sp238Arguments(t, sp232Transfers(sent)[0])
	functions = append(functions, function{name: ActivationStateFunctionName, failure: ErrActivationState, store: r.chain.shards[0].store,
		good: func() *vmcommon.ContractCallInput { return r.call(0, activationArguments...) },
		run: func(i *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return r.owners[0].Function().ProcessBuiltinFunction(nil, nil, i)
		}})

	// The bootstrap state on shard 1 of its world.
	b := sp238BootstrapNew(t)
	bootstrap := b.owner().Function()
	functions = append(functions, function{name: BootstrapStateFunctionName, failure: ErrBootstrapState, store: b.store,
		good: func() *vmcommon.ContractCallInput {
			arguments := [][]byte{b.call.token, b.call.binding, b.call.intentID, b.call.family, b.call.profile, b.call.manager, b.call.effects[0], b.call.effects[1],
				b.call.publicSchemaProfile, b.call.networkProfile}
			return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
				GasProvided: 700, CallType: vmData.AsynchronousCall,
				// DEFECTS item 80: the retained Destination entry (700) last.
				Arguments: append(append(arguments, b.call.materials...), sp280Limit(700))},
				RecipientAddr: registryDeltaSystemAddress(1), Function: BootstrapStateFunctionName}
		},
		run: func(i *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return bootstrap.ProcessBuiltinFunction(nil, nil, i)
		}})

	// The lifecycle seal on shard 0 of its world.
	s := sp232ShardNew(t, 0)
	sp237Install(t, s)
	sp237Put(t, s, sp232Token, 2, "SETUP")
	sealBinding := sp237SetupBinding(s, 2)
	functions = append(functions, function{name: LifecycleSealFunctionName, failure: ErrLifecycleSeal, store: s.store,
		good: func() *vmcommon.ContractCallInput { return sp237Seal(0, sp232Token, 2, "SETUP_SEALED", sealBinding) },
		run:  s.call})

	// The registry delta on shard 0 (SP2-22's shard registry). Its whole
	// protection against a contract is the equality with one address.
	registryStore := qualContainmentStore(t)
	registry, err := NewShardRegistry(registryStore, 0)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	delta := registry.DeltaFunction()
	functions = append(functions, function{name: RegistryDeltaFunctionName, failure: ErrInvalidRegistryDelta, store: registryStore,
		good: func() *vmcommon.ContractCallInput { return sp222Delta("TOKEN-abcdef", 0) },
		run: func(i *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			return delta.ProcessBuiltinFunction(nil, nil, i)
		}})

	for _, f := range functions {
		refused := func(label string, input *vmcommon.ContractCallInput) {
			root, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			output, err := f.run(input)
			require.ErrorIs(t, err, f.failure, "%s, %s", f.name, label)
			require.Nil(t, output, "%s, %s", f.name, label)
			require.Equal(t, journal, f.store.JournalLen(), "%s, %s: no journal entry", f.name, label)
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after, "%s, %s: the same root", f.name, label)
		}
		for label, callType := range callTypes {
			input := f.good()
			input.CallerAddr, input.CallType = bytes.Clone(contract), callType
			refused("a contract as caller, "+label, input)
			if callType != vmData.AsynchronousCall {
				input = f.good()
				input.CallType = callType
				refused("the valid caller, "+label, input)
			}
		}
		// A contract that names itself as the recipient too.
		input := f.good()
		input.CallerAddr, input.RecipientAddr = bytes.Clone(contract), bytes.Clone(contract)
		refused("a contract as caller and recipient", input)
		// The valid call is applied.
		output, err := f.run(f.good())
		require.NoError(t, err, f.name)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, f.name)
	}
}
