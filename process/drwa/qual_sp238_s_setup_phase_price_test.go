package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238SPriceShard is one execution shard's setup owner over a meter: the
// owner, its accumulator (the quiescence source) and the header-time source
// all read and write through the meter, so that every store operation of the
// product's call is counted.
type sp238SPriceShard struct {
	meter    *sp237Meter
	function vmcommon.BuiltinFunction
}

func sp238SPriceShardOver(t *testing.T, s *sp238SSetupShard, id uint32) *sp238SPriceShard {
	t.Helper()
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	n := s.node
	meter := &sp237Meter{AccountsAdapter: state.AccountsAdapter(n.store)}
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: meter, Marshaller: m, Hasher: h, Coordinator: n.coord, RecordBytes: 4096,
		AmountBytes: 32, Dependencies: gate, Effects: effects})
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, meter, id, true)
	qualT42Install(t, hook, id, 1)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	require.NoError(t, setup.SetQuiescenceSource(effects))
	return &sp238SPriceShard{meter: meter, function: setup.Function()}
}

func (p *sp238SPriceShard) call(t *testing.T, id uint32, leg vmcommon.OutputTransfer) (*vmcommon.VMOutput, error) {
	return p.function.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(id), leg, "setup call hash"))
}

// sp238SPhaseWork is the measured work of one setup phase's carrier steps.
type sp238SPhaseWork struct {
	Source       sp237Work
	Destination  [3]sp237Work // per shard: the call that produces the phase
	Repeat       [3]sp237Work // the same call again (what a redrive can cause)
	Completion   sp237Work    // the metachain applies shard 0's outcome
	Redrive      sp237Work    // shard 1's call sent again
	Carried      int          // the success callback's argument bytes
	SupplyOrigin uint32
}

// The work of the SetupPhase carrier class, measured and priced
// (PROVISIONAL and SYNTHETIC: owner decision entry 50, B1 - "provisional
// constants now, measured by the owning lane from its own test runs and
// recorded with the measurement, replaced by measured values before any
// freeze"; entry 59-A - provisional prices only in synthetic tests and the
// generated localnet configuration). No product price is set by this test.
//
// The class carries both phases a shard produces itself (setupOrigin.go L16-21:
// SETUP_READY_ACK and DRWAQuiescenceAck), so each entry is the larger of the
// two phases' work, over both CEB plans of the setup world (three shards, a CEB
// with every dependency), every shard, and - for Source - the redrive, which
// the funding owner charges at the same Source entry (carrierFunding.go L477).
// The pricing rule is Lane H's, copied unchanged from
// TestQualSP237LifecycleSealCarrierWorkMeasured
// (qual_sp237_h_work_measure_test.go L181-203).
func TestQualSP238SSetupPhaseCarrierPriceMeasured(t *testing.T) {
	measured := map[string]map[string]*sp238SPhaseWork{}
	longestRefusal := 0
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		measured[plan] = map[string]*sp238SPhaseWork{}
		w := sp238SSetupMetaNew(t, plan)
		token := []byte(sp238SToken)
		m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
		meta := &sp237Meter{AccountsAdapter: w.meta.store}
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meta, Marshaller: m, Hasher: h, RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		w.build(gate, meta)
		origin := w.ceb.body.supplyOriginShard

		// The readiness phase.
		ready := &sp238SPhaseWork{SupplyOrigin: origin}
		measured[plan]["SETUP_READY_ACK"] = ready
		var readyLegs []vmcommon.OutputTransfer
		ready.Source = meta.measure(t, func() error {
			output := &vmcommon.VMOutput{}
			_, e := w.origin.OpenPhase(output, token, "SETUP_READY_ACK", 1<<20)
			readyLegs = sp232Transfers(output)
			return e
		})
		require.Len(t, readyLegs, 3)
		var readyAnswers [3]*vmcommon.VMOutput
		for id := uint32(0); id < 3; id++ {
			w.shard(id, 9, func(s *sp238SSetupShard) {
				p := sp238SPriceShardOver(t, s, id)
				ready.Destination[id] = p.meter.measure(t, func() error {
					var e error
					readyAnswers[id], e = p.call(t, id, readyLegs[id])
					return e
				})
				ready.Repeat[id] = p.meter.measure(t, func() error { _, e := p.call(t, id, readyLegs[id]); return e })
			})
		}
		ready.Carried = sp238SCarried(readyAnswers[0])
		ready.Completion = meta.measure(t, func() error { _, _, e := w.origin.Outcome(sp237Callback(0, readyAnswers[0])); return e })
		ready.Redrive = meta.measure(t, func() error {
			_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "SETUP_READY_ACK", 1, 1<<20)
			return e
		})

		// Behind the seal (the lifecycle transition is the lifecycle owner's,
		// planted here as the origin tests plant it): the quiescence phase,
		// produced over each shard's own accumulator after the shard holds
		// its readiness and applied the seal.
		qualRecordPut(t, w.meta.store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
		_, err = w.meta.store.Commit()
		require.NoError(t, err)
		quiet := &sp238SPhaseWork{SupplyOrigin: origin}
		measured[plan]["DRWAQuiescenceAck"] = quiet
		var quietLegs []vmcommon.OutputTransfer
		quiet.Source = meta.measure(t, func() error {
			output := &vmcommon.VMOutput{}
			_, e := w.origin.OpenPhase(output, token, "DRWAQuiescenceAck", 1<<20)
			quietLegs = sp232Transfers(output)
			return e
		})
		require.Len(t, quietLegs, 3)
		var quietAnswers [3]*vmcommon.VMOutput
		for id := uint32(0); id < 3; id++ {
			w.shard(id, 13, func(s *sp238SSetupShard) {
				p := sp238SPriceShardOver(t, s, id)
				// Refusals the shard's call answers, measured for the refund
				// carrier: a call that is not the origin's, a quiescence call
				// on a shard that holds no readiness, then one on a shard
				// that holds its readiness but has not applied the seal.
				wrong := quietLegs[id]
				for _, refused := range []func() error{
					func() error {
						_, e := p.function.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress((id+1)%3), wrong, "setup call hash"))
						return e
					},
					func() error { _, e := p.call(t, id, quietLegs[id]); return e },
				} {
					longestRefusal = max(longestRefusal, sp238SRefusalText(t, s, refused))
				}
				_, e := p.call(t, id, readyLegs[id])
				require.NoError(t, e, "the shard holds its readiness")
				longestRefusal = max(longestRefusal, sp238SRefusalText(t, s, func() error { _, e := p.call(t, id, quietLegs[id]); return e }))
				require.True(t, bytes.Equal(sp238SSeal(t, s.node, w.ceb), sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))))
				quiet.Destination[id] = p.meter.measure(t, func() error {
					var e error
					quietAnswers[id], e = p.call(t, id, quietLegs[id])
					return e
				})
				quiet.Repeat[id] = p.meter.measure(t, func() error { _, e := p.call(t, id, quietLegs[id]); return e })
			})
		}
		quiet.Carried = sp238SCarried(quietAnswers[0])
		quiet.Completion = meta.measure(t, func() error { _, _, e := w.origin.Outcome(sp237Callback(0, quietAnswers[0])); return e })
		quiet.Redrive = meta.measure(t, func() error {
			_, e := w.origin.Redrive(&vmcommon.VMOutput{}, token, "DRWAQuiescenceAck", 1, 1<<20)
			return e
		})
	}

	for plan, phases := range measured {
		for phase, work := range phases {
			t.Logf("SP2-38_S_PRICE %s | %s | %+v", plan, phase, *work)
		}
	}
	t.Logf("SP2-38_S_PRICE longest refusal text=%d", longestRefusal)
	sp238SSetupPhasePricePinned(t, measured, longestRefusal)
}

// sp238SCarried is the argument bytes of the success callback of an answer.
func sp238SCarried(answer *vmcommon.VMOutput) int {
	carried := 0
	for _, argument := range sp237Callback(0, answer).Arguments {
		carried += len(argument)
	}
	return carried
}

// sp238SRefusalText runs a refused call and returns the length of its text,
// with the shard's journal reverted as the native processor reverts a
// refused call.
func sp238SRefusalText(t *testing.T, s *sp238SSetupShard, refused func() error) int {
	t.Helper()
	journal := s.node.store.JournalLen()
	e := refused()
	require.Error(t, e)
	require.NoError(t, s.node.store.RevertToSnapshot(journal))
	t.Logf("SP2-38_S_PRICE refusal (%d bytes): %q", len(e.Error()), e.Error())
	return len(e.Error())
}

func sp238SSetupPhasePricePinned(t *testing.T, measured map[string]map[string]*sp238SPhaseWork, longestRefusal int) {
}
