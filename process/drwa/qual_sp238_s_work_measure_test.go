package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// The work of the SetupPhase carrier class, measured (owner decision entry
// 50, B1: provisional values for synthetic qualification come from the owning
// lane's own test runs, recorded with the measurement; the meter is the seal
// measurement's). Each of the class's entries is one step below, for the
// readiness phase, whose destination does the most (it initializes). The
// numbers are the store operations of the owners; nothing is asserted about
// their size, only that each step ran. The logged lines are the record.
func TestQualSP238SSetupPhaseCarrierWorkMeasured(t *testing.T) {
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		w := sp238SSetupMetaNew(t, plan)
		token := []byte(sp238SToken)
		m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
		meta := &sp237Meter{AccountsAdapter: w.meta.store}
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meta, Marshaller: m, Hasher: h, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		w.build(gate, meta)
		log := func(step string, work sp237Work) {
			t.Logf("SP2-38_S_WORK %s | %s | loads=%d saves=%d reads=%d readBytes=%d writes=%d writtenBytes=%d", plan, step,
				work.Loads, work.Saves, work.Reads, work.ReadBytes, work.Writes, work.WrittenBytes)
		}

		// Source: admit the phase, create its record, reserve the funding,
		// emit one call per shard.
		var legs []vmcommon.OutputTransfer
		log("source: open the readiness phase, reserve, emit three calls", meta.measure(t, func() error {
			output := &vmcommon.VMOutput{}
			_, e := w.origin.OpenPhase(output, token, "SETUP_READY_ACK", 1<<20)
			legs = sp232Transfers(output)
			return e
		}))
		require.Len(t, legs, 3)
		t.Logf("SP2-38_S_WORK %s | call data bytes=%d", plan, len(legs[0].Data))

		// Destination: the supply-origin shard (it writes the SupplyState too)
		// and one other shard, each over its own meter.
		origin := w.ceb.body.supplyOriginShard
		var answers [3]*vmcommon.VMOutput
		var shards [3]*sp238SSetupShard
		for id := uint32(0); id < 3; id++ {
			shards[id] = w.shard(id, 9, func(s *sp238SSetupShard) {
				n := s.node
				meter := &sp237Meter{AccountsAdapter: state.AccountsAdapter(n.store)}
				shardGate, e := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
				require.NoError(t, e)
				require.NoError(t, shardGate.InstallCEBDecoder())
				effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
				require.NoError(t, e)
				setup, e := NewSetupShard(ArgsSetupShard{Accounts: meter, Marshaller: m, Hasher: h, Coordinator: n.coord, RecordBytes: 4096,
					AmountBytes: 32, Dependencies: shardGate, Effects: effects})
				require.NoError(t, e)
				// The header-time source is a hook over the meter itself, so
				// the owner's own setter and every identity check of the call
				// stand as on a node.
				hook, _ := qualT42Hook(t, meter, id, true)
				qualT42Install(t, hook, id, 1)
				require.NoError(t, setup.SetHeaderTimeSource(hook))
				role := "a shard that is not the supply origin"
				if id == origin {
					role = "the supply-origin shard"
				}
				call := func() error {
					var callErr error
					answers[id], callErr = setup.Function().ProcessBuiltinFunction(nil, nil,
						sp232Input(t, registryDeltaSystemAddress(id), legs[id], "setup call hash"))
					return callErr
				}
				log("destination: "+role+" initializes, commits and acknowledges", meter.measure(t, call))
				log("destination: "+role+", the same call again", meter.measure(t, call))
				s.outputs = append(s.outputs, answers[id])
			})
		}
		answer := 0
		for _, item := range answers[0].ReturnData {
			answer += len(item)
		}
		t.Logf("SP2-38_S_WORK %s | answer bytes=%d", plan, answer)

		// Completion: the metachain applies one shard's outcome; and a redrive
		// of a shard whose outcome has not arrived.
		log("completion: one shard's outcome", meta.measure(t, func() error {
			_, _, e := w.origin.Outcome(sp237Callback(0, answers[0]))
			return e
		}))
		log("redrive of one shard", meta.measure(t, func() error {
			_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1, 1<<20)
			return e
		}))
	}
}
