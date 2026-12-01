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
	measured, longestRefusal := sp238SMeasureSetupPhase(t, sp238SSetupMetaNew)
	sp238SSetupPhasePricePinned(t, measured, longestRefusal)
}

// sp238SMeasureSetupPhase measures the SetupPhase carrier's steps on the
// worlds newWorld builds, one per CEB plan (DEFECTS 76: the same measurement
// on a world of other inputs), and logs them.
func sp238SMeasureSetupPhase(t *testing.T, newWorld func(*testing.T, string) *sp238SSetupMeta) (map[string]map[string]*sp238SPhaseWork, int) {
	t.Helper()
	measured := map[string]map[string]*sp238SPhaseWork{}
	longestRefusal := 0
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		measured[plan] = map[string]*sp238SPhaseWork{}
		w := newWorld(t, plan)
		token := bytes.Clone(w.token())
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
		qualRecordPut(t, w.meta.store, sp238SLifecycleKey(string(token)), sp238SLifecycle(string(token), 1, "SETUP_SEALED"))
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
				// Refusals the shard's call answers, still measured (they
				// price nothing now; see the pin): a call that is not the
				// origin's, a quiescence call on a shard that holds no
				// readiness, then one on a shard that holds its readiness but
				// has not applied the seal.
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
	return measured, longestRefusal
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

// sp238SSetupPhasePricePinned prices the measured work by Lane H's rule
// (sp238CarrierPriced, sp238CarrierAnswer: qual_sp237_h_work_measure_test.go
// L181-203 unchanged) and pins it, so that a change of the work shows.
// These are the WORLD's figures (R = 5 small references, a 12-character
// fungible token). The class's provisional price is its maximum over the
// admissible inputs (DEFECTS 76): TestQualSP238SSetupPhaseCarrierPriceAtThe-
// Maximum, qual_sp238_s_max_world_test.go.
//   - Source: the largest priced source over plans and phases, the redrive
//     included (the funding owner charges a redrive at Source).
//   - Destination: the largest priced destination over plans, phases and
//     shards (a repeated call writes nothing and is smaller). The shard
//     consumes it from the leg (DEFECTS 80).
//   - Completion: the largest priced completion.
//   - Success: 0 (DEFECTS 80; Claude A's decision, overrulable by the
//     owner). Measured through processor V2 (runs v2m and v2s0 of
//     evidence/d80_setup_limit_s_20261130): the metachain's callback reader
//     of this class consumes exactly Completion; the answer's own entry came
//     back unused as a refund to the ESDT system contract. The longest
//     success callback stays measured (52 bytes) and is pinned with the
//     reserve its former entry added.
//   - Refund: 0 (DEFECTS items 72/73, every class; Claude A's engineering
//     choice, overrulable by the owner). Measured through processor V2 (run
//     refuse_m2, Lane H, 30 November 2026): a refused leg of this class - a
//     SetupPhase leg with its token altered - ends as a user error at the
//     shard, which consumes the leg's whole gas, and its callback reaches the
//     metachain with GasLimit 0 and no DRWA reader. A refund entry is never
//     spent. The refusals stay measured; the longest prices nothing now and
//     is pinned with the reserve its former entry added.
//
// The content of 8c90c33e57 (the SetupPhase price pinned, Refund 0), carried
// here on the tree with DEFECTS 77's single reads and DEFECTS 80's leg: the
// reads fell, the writes did not change.
//
// PROVISIONAL and SYNTHETIC (owner decision entry 50, B1; entry 59-A): not a
// production price; no product price is set here.
func sp238SSetupPhasePricePinned(t *testing.T, measured map[string]map[string]*sp238SPhaseWork, longestRefusal int) {
	t.Helper()
	require.Len(t, measured, 2, "both CEB plans")
	var source, destination, completion uint64
	carried := 0
	for plan, phases := range measured {
		require.Len(t, phases, 2, "%s: both phases of the class", plan)
		for _, work := range phases {
			source = max(source, sp238CarrierPriced(work.Source), sp238CarrierPriced(work.Redrive))
			for id := range work.Destination {
				require.Zero(t, work.Repeat[id].Writes, "a repeated call writes nothing")
				destination = max(destination, sp238CarrierPriced(work.Destination[id]))
			}
			completion = max(completion, sp238CarrierPriced(work.Completion))
			carried = max(carried, work.Carried)
		}
	}
	require.Equal(t, 52, carried, "the longest success callback")
	require.Equal(t, 38, longestRefusal, "the exact route-only refusal text measured")

	proposed := CarrierPrice{Source: source, Destination: destination, Success: 0, Refund: 0, Completion: completion}
	require.Equal(t, CarrierPrice{Source: 18530750, Destination: 14714550, Success: 0, Refund: 0, Completion: 5202300}, proposed)
	legGas, err := carrierLegGas(proposed)
	require.NoError(t, err, "the proposed entries give a leg its gas without overflow")
	require.EqualValues(t, 19916850, legGas, "Destination + Completion")
	require.EqualValues(t, 18530750+3*19916850, proposed.Source+3*legGas, "an open on three shards reserves 78,281,300")

	// The former entries, on this work: Success the answer of the longest
	// success callback (e21781b147), Refund the answer of the return code
	// and the longest refusal text (e21781b147; set to 0 by 8c90c33e57).
	formerSuccess := proposed
	formerSuccess.Success = sp238CarrierAnswer(carried)
	require.EqualValues(t, 128000, formerSuccess.Success, "the former success entry")
	formerSuccessLeg, err := carrierLegGas(formerSuccess)
	require.NoError(t, err)
	require.EqualValues(t, 128000, formerSuccessLeg-legGas, "the over-reservation per leg the success entry added (DEFECTS 80)")
	formerRefund := formerSuccess
	formerRefund.Refund = sp238CarrierAnswer(1 + longestRefusal)
	require.EqualValues(t, 108500, formerRefund.Refund, "the former refund formula on the route-only message")
	formerRefundLeg, err := carrierLegGas(formerRefund)
	require.NoError(t, err)
	require.EqualValues(t, 0, formerRefundLeg-formerSuccessLeg, "the shorter refusal reserve is below the former success reserve")
	// The historical measurement is still pinned as a diagnostic calculation.
	historical := formerSuccess
	historical.Refund = sp238CarrierAnswer(1 + 77)
	require.EqualValues(t, 167000, historical.Refund, "historical diagnostic refund entry")
	historicalLeg, err := carrierLegGas(historical)
	require.NoError(t, err)
	require.EqualValues(t, 39000, historicalLeg-formerSuccessLeg, "historical over-reservation above Success (DEFECTS 72/73)")
	t.Logf("SP2-38_S_PRICE provisional SetupPhase %+v leg=%d (with the former success entry %d, with both former entries %d)",
		proposed, legGas, formerSuccessLeg, formerRefundLeg)
}
