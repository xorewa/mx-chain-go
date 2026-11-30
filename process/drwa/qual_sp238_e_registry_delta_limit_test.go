package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// DEFECTS 80 (Lane E's finding, run rd76g; Claude A's rule, refined on Part
// A L5456-5462): a registry delta carries its retained destination work - the
// funding's retained Price.Destination - as its LAST argument, eight bytes
// big-endian (Part A L3222, as the admin envelope's work limit), so that the
// shard consumes its own partition (AM-004) without repricing an accepted
// obligation (AR-13 Funding). The delta is a replication leg: its budget is
// the origin's, and "a destination may not silently drop an ack because of
// insufficient DRWA work budget" (L5460-5461) - so the shard consumes
// min(limit, provided) and NEVER refuses for budget. A funded delta always
// brings at least its limit and pays it in full; a delta emitted without gas
// is applied and consumes nothing, as before. A redrive re-emits the retained
// leg byte for byte (L5461).

var sp238ERegistryDeltaPriced = CarrierPrice{Source: 4000, Destination: 700, Success: 9000, Refund: 0, Completion: 51000}

func sp238ERegistryWith(t *testing.T, price CarrierPrice) *sp279Registry {
	t.Helper()
	w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{RegistryDeltaCarrierClass: price})
	registration, boundary, err := NewRegistryRegistration(w.store,
		&testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}, 8)
	require.NoError(t, err)
	require.NoError(t, registration.SetCarrierFunding(w.funding))
	return &sp279Registry{sp279World: w, registration: registration, boundary: boundary}
}

func sp238ELimit(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// sp238EDeltaWith is a delta of the new form with its limit and gas.
func sp238EDeltaWith(token string, ordinal, limit, gas uint64) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: gas,
			CallType:  vmData.AsynchronousCall,
			Arguments: [][]byte{[]byte(token), binary.BigEndian.AppendUint64(nil, ordinal), sp238ELimit(limit)}},
		RecipientAddr: registryDeltaSystemAddress(0), Function: RegistryDeltaFunctionName,
	}
}

func TestQualSP238AFundedDeltaCarriesItsRetainedDestinationWorkLast(t *testing.T) {
	r := sp238ERegistryWith(t, sp238ERegistryDeltaPriced)
	require.NoError(t, r.registration.RegisterToken(func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		return []byte(sp238Token), &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: sp279Total(sp238ERegistryDeltaPriced, 3)}, nil
	}))
	_, outputs, err := r.boundary.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 1)
	deltas := sp279Deltas(t, outputs[0])
	require.Len(t, deltas, 3)
	want := []byte(RegistryDeltaFunctionName + "@" + hexEncode([]byte(sp238Token)) + "@" + hexEncode(sp238ELimit(0)) + "@" +
		hexEncode(sp238ELimit(sp238ERegistryDeltaPriced.Destination)))
	for shard, delta := range deltas {
		require.Equal(t, want, delta.Data, "shard %d: token, ordinal, the retained destination work", shard)
		require.Equal(t, sp279Leg(sp238ERegistryDeltaPriced), delta.GasLimit)
	}
	// The redrive re-emits the same leg, byte for byte.
	output := &vmcommon.VMOutput{}
	_, err = r.funding.RedriveRegistryDelta(output, []byte(sp238Token), 0, 1, 3, 1<<20)
	require.NoError(t, err)
	redriven := sp279Deltas(t, output)
	require.Equal(t, deltas[1].Data, redriven[1].Data)
	require.Equal(t, deltas[1].GasLimit, redriven[1].GasLimit)
}

func TestQualSP238TheShardConsumesTheDeltasLimitAndNeverRefusesForBudget(t *testing.T) {
	const limit = 700
	for label, c := range map[string]struct {
		gas, remaining uint64
	}{
		"a funded delta: exactly its limit":           {limit + 60000, 60000},
		"a delta given exactly its limit":             {limit, 0},
		"a delta given less: applied, all it brought": {limit - 1, 0},
		"a delta without gas: applied, nothing":       {0, 0},
	} {
		s := sp238EShardRegistry(t)
		output, err := s.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp238EDeltaWith(sp238Token, 0, limit, c.gas))
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, label)
		require.Equal(t, c.remaining, output.GasRemaining, label)
		require.Equal(t, [][]byte{[]byte(sp238Token), binary.BigEndian.AppendUint64(nil, 0)}, output.ReturnData, "%s: the answer is unchanged", label)
		held, err := s.ClassifyToken([]byte(sp238Token))
		require.NoError(t, err)
		require.True(t, held, "%s: applied", label)
		// The same member again (a redrive): the same answer, the same charge.
		again, err := s.DeltaFunction().ProcessBuiltinFunction(nil, nil, sp238EDeltaWith(sp238Token, 0, limit, c.gas))
		require.NoError(t, err, label)
		require.Equal(t, c.remaining, again.GasRemaining, label)
	}
	// The limit is the last argument, of eight bytes; the two before it are
	// checked as before.
	s := sp238EShardRegistry(t)
	for label, change := range map[string]func(input *vmcommon.ContractCallInput){
		"the old form without a limit": func(input *vmcommon.ContractCallInput) { input.Arguments = input.Arguments[:2] },
		"a fourth argument":            func(input *vmcommon.ContractCallInput) { input.Arguments = append(input.Arguments, []byte("x")) },
		"a seven-byte limit":           func(input *vmcommon.ContractCallInput) { input.Arguments[2] = input.Arguments[2][1:] },
		"a seven-byte ordinal":         func(input *vmcommon.ContractCallInput) { input.Arguments[1] = input.Arguments[1][1:] },
	} {
		input := sp238EDeltaWith(sp238Token, 0, limit, limit)
		change(input)
		_, err := s.DeltaFunction().ProcessBuiltinFunction(nil, nil, input)
		require.ErrorIs(t, err, ErrInvalidRegistryDelta, label)
	}
}

func sp238EShardRegistry(t *testing.T) *ShardRegistry {
	t.Helper()
	registry, err := NewShardRegistry(qualContainmentStore(t), 0)
	require.NoError(t, err)
	require.NoError(t, registry.BeginExecution())
	return registry
}
