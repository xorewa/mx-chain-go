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

// Tests owed by Lane S's independent model of the shard state application
// (evidence/sp2_17_models_s_20261130/RESULT.md, items 5 and 6).

// Item 5 (Part A L5460: "A destination may not silently drop an ack because
// of insufficient DRWA work budget"): the bootstrap-state built-in with zero
// and with one unit of gas still applies the state and writes the shard's
// acknowledgement items. Restated under DEFECTS item 80 (before: "it consumes
// none of the gas it is given"): the leg carries its retained Destination
// entry as its last argument (here 700) and the built-in consumes
// min(limit, gas) - with gas 0 nothing, with gas 1 that one unit - and is
// never refused for its budget.
func TestQualSP238BootstrapStateAppliesAndAcknowledgesWithZeroOrMinimalGas(t *testing.T) {
	for _, gas := range []uint64{0, 1} {
		b := sp238BootstrapNew(t)
		arguments := [][]byte{b.call.token, b.call.binding, b.call.intentID, b.call.family, b.call.profile, b.call.manager, b.call.effects[0], b.call.effects[1],
			b.call.publicSchemaProfile, b.call.networkProfile}
		input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: gas, CallType: vmData.AsynchronousCall, Arguments: append(append(arguments, b.call.materials...), sp280Limit(700))},
			RecipientAddr: registryDeltaSystemAddress(1), Function: BootstrapStateFunctionName}
		output, err := b.owner().Function().ProcessBuiltinFunction(nil, nil, input)
		require.NoError(t, err, "gas %d", gas)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, "gas %d", gas)
		require.Equal(t, uint64(0), output.GasRemaining, "gas %d: consumed min(700, gas) = gas", gas)
		require.NotEmpty(t, b.value(b.ackKey()), "gas %d: the phase's acknowledgement item", gas)
		require.NotEmpty(t, b.value(b.stateKey()), "gas %d: the shard's commitment", gas)
	}
}

// Item 6 (bootstrapState.go, the accepting branch for a typed item whose type
// byte is 0): while the native type function is NOT active a shard whose
// token item is the typed false item with type 0 applies the bootstrap state
// and commits to exactly that item; while it IS active the same item is not
// the materialised type and is refused, nothing written.
func TestQualSP238BootstrapStateWithATypeZeroItemFollowsTheNativeTypeRule(t *testing.T) {
	inactive := sp238BootstrapNew(t)
	inactive.required = false
	qualRecordPut(t, inactive.store, inactive.typeKey, []byte{0, 0})
	applied, err := inactive.owner().Apply(inactive.call)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, inactive.expected([]byte{0, 0}, 0), inactive.value(inactive.stateKey()), "committed to the type-0 item")

	active := sp238BootstrapNew(t)
	active.required = true
	qualRecordPut(t, active.store, active.typeKey, []byte{0, 0})
	root, err := active.store.RootHash()
	require.NoError(t, err)
	_, err = active.owner().Apply(active.call)
	require.ErrorIs(t, err, ErrTokenTypeNotMaterialized)
	after, err := active.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after, "nothing written")
	require.Empty(t, active.value(active.stateKey()))
}

// Item 5, for the activation-state built-in: with zero gas the shard applies
// the replicated activation and holds its Activation record replica.
// Restated under DEFECTS item 80 (before: "none of the gas is consumed"): the
// built-in consumes min(limit, gas) of its leg's retained Destination entry -
// with gas 0, nothing - and is never refused for its budget.
func TestQualSP238ActivationStateAppliesWithZeroGas(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	output := &vmcommon.VMOutput{}
	_, err := r.origin.Replicate(output, r.e.token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	_, arguments := sp238Arguments(t, legs[0])
	input := r.call(0, arguments...)
	input.GasProvided = 0
	result, err := r.owners[0].Function().ProcessBuiltinFunction(nil, nil, input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	require.Zero(t, result.GasRemaining)
	require.NotEmpty(t, r.shardValue(0, append([]byte(registrationActivationPrefix), r.e.token...)), "the Activation record replica")
}
