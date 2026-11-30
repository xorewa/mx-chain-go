package drwa

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 80, SetupPhase (Claude A's rule for the replication carriers,
// refined with Lane H; Part A L5456-5462: the replication budget is the
// origin's, reserved before the transition, and (L5460-5461) "a destination may not
// silently drop an ack because of insufficient DRWA work budget"):
//   - the origin carries the RETAINED Destination entry as the leg's LAST
//     argument, eight bytes big-endian, and a redrive re-emits the retained
//     leg byte for byte;
//   - the shard takes that limit, applies the leg as before from the other
//     arguments, and consumes min(limit, the gas the leg brought): with gas 0
//     or 1 the leg is still applied and acknowledged;
//   - a leg without the limit, or with a limit that is not eight bytes, is
//     not a SetupPhase leg: refused, nothing written.

// sp238SLimitShard is one execution shard's setup function in the setup world.
func sp238SLimitShard(t *testing.T, s *sp238SSetupShard, id uint32) vmcommon.BuiltinFunction {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	n := s.node
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: n.store, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: m, Hasher: h, Coordinator: n.coord, RecordBytes: 4096,
		AmountBytes: 32, Dependencies: n.gate, Effects: effects})
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, n.store, id, true)
	qualT42Install(t, hook, id, 1)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	require.NoError(t, setup.SetQuiescenceSource(effects))
	return setup.Function()
}

// sp238SLimitWorld opens the readiness phase on a setup world and returns it
// with its three legs.
func sp238SLimitWorld(t *testing.T, plan string) (*sp238SSetupMeta, []vmcommon.OutputTransfer) {
	t.Helper()
	w := sp238SSetupMetaNew(t, plan)
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: w.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	w.build(gate, w.meta.store)
	output := &vmcommon.VMOutput{}
	_, err = w.origin.OpenPhase(output, []byte(sp238SToken), "SETUP_READY_ACK", 1<<20)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 3)
	return w, legs
}

func TestQualSP238STheSetupLegCarriesTheRetainedDestinationLast(t *testing.T) {
	price := sp238SPrices[SetupPhaseCarrierClass]
	w, legs := sp238SLimitWorld(t, "preserve-and-close")
	limit := hex.EncodeToString(binary.BigEndian.AppendUint64(nil, price.Destination))
	for i, leg := range legs {
		fields := strings.Split(string(leg.Data), "@")
		require.Len(t, fields, 6, "leg %d: the name, the token, the epoch, the phase, the binding and the limit", i)
		require.Equal(t, SetupPhaseFunctionName, fields[0])
		require.Equal(t, limit, fields[5], "leg %d: the retained Destination, eight bytes big-endian", i)
		require.EqualValues(t, price.Destination+max(price.Success, price.Refund)+price.Completion, leg.GasLimit)
	}

	// A redrive re-emits the retained leg byte for byte.
	redriven := &vmcommon.VMOutput{}
	_, err := w.origin.Redrive(redriven, []byte(sp238SToken), "SETUP_READY_ACK", 1, 1<<20)
	require.NoError(t, err)
	again := sp232Transfers(redriven)
	require.Len(t, again, 1)
	require.Equal(t, legs[1].Data, again[0].Data, "the same bytes")
	require.Equal(t, legs[1].GasLimit, again[0].GasLimit)
}

func TestQualSP238STheSetupDestinationConsumesItsLimitAndNeverRefusesForBudget(t *testing.T) {
	price := sp238SPrices[SetupPhaseCarrierClass]
	for name, c := range map[string]struct{ provided, remaining uint64 }{
		"the leg's own gas":            {price.Destination + max(price.Success, price.Refund) + price.Completion, max(price.Success, price.Refund) + price.Completion},
		"exactly the limit":            {price.Destination, 0},
		"one unit more than the limit": {price.Destination + 1, 1},
		"one unit":                     {1, 0},
		"no gas":                       {0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w, legs := sp238SLimitWorld(t, "preserve-and-close")
			w.shard(1, 9, func(s *sp238SSetupShard) {
				function := sp238SLimitShard(t, s, 1)
				input := sp232Input(t, registryDeltaSystemAddress(1), legs[1], "setup call hash")
				input.GasProvided = c.provided
				out, err := function.ProcessBuiltinFunction(nil, nil, input)
				require.NoError(t, err, "never refused for budget")
				require.Equal(t, vmcommon.Ok, out.ReturnCode)
				require.Equal(t, c.remaining, out.GasRemaining, "consumed min(limit, provided)")
				fields := strings.Split(string(legs[1].Data), "@")
				binding, err := hex.DecodeString(fields[4])
				require.NoError(t, err)
				ackKey, ackValue, err := convergenceAckItem(sp238SCodec(t, s.node.store), binding, 1)
				require.NoError(t, err)
				require.Equal(t, ackValue, s.node.value(ackKey), "applied and acknowledged")

				// A repeat consumes the same.
				input.GasProvided = c.provided
				out, err = function.ProcessBuiltinFunction(nil, nil, input)
				require.NoError(t, err)
				require.Equal(t, c.remaining, out.GasRemaining, "a repeat consumes min(limit, provided) too")
			})
		})
	}
}

func TestQualSP238SALegWithoutItsLimitIsNoSetupLeg(t *testing.T) {
	w, legs := sp238SLimitWorld(t, "preserve-and-close")
	for name, change := range map[string]func(arguments [][]byte) [][]byte{
		"no limit":               func(a [][]byte) [][]byte { return a[:len(a)-1] },
		"a limit of seven bytes": func(a [][]byte) [][]byte { a[len(a)-1] = a[len(a)-1][1:]; return a },
		"a limit of nine bytes":  func(a [][]byte) [][]byte { a[len(a)-1] = append([]byte{0}, a[len(a)-1]...); return a },
		"one argument more":      func(a [][]byte) [][]byte { return append(a, []byte{1}) },
	} {
		w.shard(1, 9, func(s *sp238SSetupShard) {
			function := sp238SLimitShard(t, s, 1)
			input := sp232Input(t, registryDeltaSystemAddress(1), legs[1], "setup call hash")
			input.Arguments = change(input.Arguments)
			root := s.node.root()
			_, err := function.ProcessBuiltinFunction(nil, nil, input)
			require.ErrorIs(t, err, ErrSetupShard, name)
			require.Equal(t, root, s.node.root(), "%s: nothing written", name)
		})
	}
}

// A short leg (Claude A's gap, the form of Lane H's
// qual_sp238_h_d80_destination_gas_test.go): one unit under its limit, it is
// applied and acknowledged at the shard and keeps all it brings, so its
// callback carries nothing and gets NO outcome - the funding owner refuses it
// for its gas and the metachain writes nothing. The origin's remedy is a
// redrive at the retained entries (Part A L5461), which re-emits the leg byte
// for byte; on the shard it is a repeat that keeps exactly its limit, and its
// callback gives the leg its one outcome.
func TestQualSP238SAShortSetupLegIsRedrivenAndItsRedriveGivesTheOutcome(t *testing.T) {
	price := sp238SPrices[SetupPhaseCarrierClass]
	token := []byte(sp238SToken)
	w, legs := sp238SLimitWorld(t, "preserve-and-close")
	leg, err := w.origin.admit(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK")
	require.NoError(t, err)
	outcomeOf := func(shard uint32) bool {
		state, readErr := w.funding.Read(SetupPhaseCarrierClass, leg.effect)
		require.NoError(t, readErr)
		return state.HasOutcome(shard)
	}
	w.shard(1, 9, func(s *sp238SSetupShard) {
		function := sp238SLimitShard(t, s, 1)
		short := sp232Input(t, registryDeltaSystemAddress(1), legs[1], "setup call hash")
		short.GasProvided = price.Destination - 1
		output, callErr := function.ProcessBuiltinFunction(nil, nil, short)
		require.NoError(t, callErr, "never refused for budget")
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		require.Zero(t, output.GasRemaining, "it keeps all it brings")
		fields := strings.Split(string(legs[1].Data), "@")
		binding, decodeErr := hex.DecodeString(fields[4])
		require.NoError(t, decodeErr)
		ackKey, ackValue, ackErr := convergenceAckItem(sp238SCodec(t, s.node.store), binding, 1)
		require.NoError(t, ackErr)
		require.Equal(t, ackValue, s.node.value(ackKey), "applied and acknowledged at the shard")

		// Its callback carries nothing and gets no outcome.
		root, rootErr := w.meta.store.RootHash()
		require.NoError(t, rootErr)
		_, _, outcomeErr := w.origin.Outcome(sp237Callback(1, output))
		t.Logf("SP2-38_S_SHORT the short leg's callback (gas %d): %v", output.GasRemaining, outcomeErr)
		require.ErrorIs(t, outcomeErr, ErrCarrierUnderfunded, "the funding owner refuses it for its gas")
		after, rootErr := w.meta.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, "the metachain writes nothing")
		require.False(t, outcomeOf(1), "no outcome")

		// The redrive: the retained leg, byte for byte.
		redriven := &vmcommon.VMOutput{}
		_, err = w.origin.Redrive(redriven, token, "SETUP_READY_ACK", 1, 1<<20)
		require.NoError(t, err)
		again := sp232Transfers(redriven)
		require.Len(t, again, 1)
		require.Equal(t, legs[1].Data, again[0].Data)
		require.Equal(t, legs[1].GasLimit, again[0].GasLimit)

		// On the shard a repeat that keeps exactly its limit; its callback
		// gives the leg its one outcome.
		repeat, repeatErr := function.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(1), again[0], "setup redrive hash"))
		require.NoError(t, repeatErr)
		require.Equal(t, again[0].GasLimit-price.Destination, repeat.GasRemaining)
		_, result, outcomeErr := w.origin.Outcome(sp237Callback(1, repeat))
		require.NoError(t, outcomeErr)
		require.True(t, result.Applied, "the redrive's callback gives the outcome")
		require.True(t, outcomeOf(1))
	})
}
