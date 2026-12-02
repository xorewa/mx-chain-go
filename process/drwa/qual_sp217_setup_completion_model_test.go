package drwa

import (
	"errors"
	"fmt"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S5/P08 v4, Architecture 2415-2420, 2465-2503, 4528-4531.
// This is a finite projection, not an admitted distributed deployment.
// Three execution shards, all earlier registration/activation and readiness
// premises supplied by the isolated qualification world. An acknowledged
// phase and its funded completion are distinct facts. Sealing needs complete
// pre-seal administration; opening needs seal and quiescence everywhere and
// current affirmative administration, authority/fence and restriction facts.
// Supply and position conditions use the actual seal-state reader.
type sp217CompletionState struct {
	phase     string
	completed uint8
}

func sp217CompletionExpected(s sp217CompletionState, next string, currentFacts uint8) (sp217CompletionState, bool) {
	if s.completed != 7 {
		return s, false
	}
	if s.phase == "SETUP" && next == "SETUP_SEALED" && currentFacts&1 != 0 {
		return sp217CompletionState{"SETUP_SEALED", 0}, true
	}
	if s.phase == "SETUP_SEALED" && next == "OPEN" && currentFacts == 7 {
		return sp217CompletionState{"OPEN", 7}, true
	}
	return s, false
}

func TestQualSP217SetupCompletionModelV4(t *testing.T) {
	const full = uint8(7)
	unavailable := errors.New("qualification premise unavailable")
	for mask := uint8(0); mask <= full; mask++ {
		t.Run(fmt.Sprintf("completion=%03b", mask), func(t *testing.T) {
			o := sp238SOpsNew(t)
			w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
			f1ControlFixture(t, o, nil)
			require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
			require.NoError(t, o.ops.SetOpenEffects(o.effects))
			require.NoError(t, o.ops.SetSupplyStateVerifier(w.origin))
			require.NoError(t, o.ops.SetPositionTrackingVerifier(w.origin))
			fence, emergency := &sp238SFences{}, &sp238SEmergency{}
			require.NoError(t, o.ops.SetOpenFenceVerifier(fence))
			require.NoError(t, o.ops.SetEmergencyHead(emergency))
			w.origin.RequirePreSealAdminPhase()
			preSeal := &f1PreSealSource{}
			require.NoError(t, w.origin.SetPreSealAdminFence(preSeal))
			source, check, err := w.origin.Phase(SetupPreSealAdminPhase)
			require.NoError(t, err)
			require.NoError(t, w.presenter.SetPhase(ConvergenceFamilySetup, SetupPreSealAdminPhase, source, check))
			seal := [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}
			open := [][]byte{token, o.frame(o.signed("OPEN"))}
			begin := func(phase string) ([]vmcommon.OutputTransfer, []byte) {
				calls := w.open(phase)
				tr, e := w.origin.transition(token, phase)
				require.NoError(t, e)
				_, binding, e := w.records.encode(tr)
				require.NoError(t, e)
				o.commit()
				return calls, binding
			}
			present := func(phase string, s *sp238SSetupShard, binding []byte, prefix string) {
				require.NoError(t, w.present(phase, s, sp238SItemKey(convergenceAckPrefix, binding),
					[][]byte{s.evidence(t, sp238SItemKey(prefix, binding))}))
				o.commit()
			}
			outcome := func(s *sp238SSetupShard, index int) {
				_, result, e := w.origin.Outcome(sp237Callback(s.shard, s.outputs[index]))
				require.NoError(t, e)
				require.True(t, result.Applied)
				o.commit()
			}
			checkFunding := func(binding []byte, mask uint8) {
				effect, e := controlBindingEffect(w.origin.codec, binding, setupPhaseEffectTag)
				require.NoError(t, e)
				funding, e := w.funding.Read(SetupPhaseCarrierClass, effect)
				require.NoError(t, e)
				require.NotNil(t, funding)
				require.EqualValues(t, 3, funding.Legs)
				for id := uint32(0); id < 3; id++ {
					require.Equal(t, mask&(1<<id) != 0, funding.HasOutcome(id))
				}
				require.Equal(t, mask == full, funding.Phase == CarrierTerminal)
			}
			checkPhase := func(s sp217CompletionState) {
				require.Equal(t, sp238SLifecycle(string(token), 1, s.phase), o.lifecycle())
				require.LessOrEqual(t, s.completed, full)
			}
			readyCalls, ready := begin(setupReadinessPhase)
			for id := uint32(0); id < 3; id++ {
				s := w.shard(id, 41, func(s *sp238SSetupShard) {
					s.deliver(s.setup(false).Function(), readyCalls[id])
				})
				present(setupReadinessPhase, s, ready, setupReadinessStatePrefix)
				outcome(s, 0)
			}
			adminCalls, adminBinding := begin(SetupPreSealAdminPhase)
			var adminShards [3]*sp238SSetupShard
			for id := uint32(0); id < 3; id++ {
				s := w.shard(id, 42, func(s *sp238SSetupShard) {
					owner := s.setup(false)
					require.NoError(t, owner.SetPreSealAdminSource(preSeal))
					s.deliver(owner.Function(), readyCalls[id])
					s.deliver(owner.Function(), adminCalls[id])
				})
				adminShards[id] = s
				present(SetupPreSealAdminPhase, s, adminBinding, setupPreSealAdminPrefix)
			}
			s := sp217CompletionState{"SETUP", 0}
			checkAdmin := func() {
				checkPhase(s)
				checkFunding(adminBinding, s.completed)
				tr, err := w.origin.transition(token, SetupPreSealAdminPhase)
				require.NoError(t, err)
				require.Equal(t, 3, w.credited(tr))
			}
			checkAdmin()
			for id := uint32(0); id < 3; id++ {
				if mask&(1<<id) != 0 {
					outcome(adminShards[id], 1)
					s.completed |= 1 << id
					checkAdmin()
				}
			}
			// Census of every subset of funded pre-seal completion, even
			// though all canonical administration ACKs already exist.
			for _, facts := range []uint8{0, 1} {
				o.admin.err = unavailable
				if facts == 1 {
					o.admin.err = nil
				}
				_, allowed := sp217CompletionExpected(s, "SETUP_SEALED", facts)
				if !allowed {
					o.refused("pre-seal incomplete/current administration", o.ops.Seal, issuer, seal)
				}
				checkAdmin()
			}
			// Conditional progress: complete the remaining exact legs and
			// establish current administration, at most three plus seal.
			steps := 1
			for id := uint32(0); id < 3; id++ {
				if s.completed&(1<<id) == 0 {
					outcome(adminShards[id], 1)
					s.completed |= 1 << id
					steps++
					checkAdmin()
				}
			}
			require.LessOrEqual(t, steps, 4)
			next, allowed := sp217CompletionExpected(s, "SETUP_SEALED", 1)
			require.True(t, allowed)
			sealedOut, e := o.run(o.ops.Seal, issuer, seal, 1000)
			require.NoError(t, e)
			require.Equal(t, vmcommon.Ok, sealedOut.ReturnCode)
			sealCalls := sp232Transfers(sealedOut)
			require.Len(t, sealCalls, 3)
			s = next
			checkPhase(s)
			o.commit()
			qCalls, qBinding := begin(setupQuiescencePhase)
			sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
			var qShards [3]*sp238SSetupShard
			for id := uint32(0); id < 3; id++ {
				sh := w.shard(id, 43, func(sh *sp238SSetupShard) {
					owner := sh.setup(true)
					require.NoError(t, owner.SetPreSealAdminSource(preSeal))
					sh.deliver(owner.Function(), readyCalls[id])
					sh.deliver(owner.Function(), adminCalls[id])
					sh.deliver(sh.sealOwner(owner).Function(), sealCalls[id])
					sh.deliver(owner.Function(), qCalls[id])
				})
				qShards[id] = sh
				require.NoError(t, w.present("SETUP_SEALED", sh, sp238SItemKey(convergenceAckPrefix, sealed), w.sealExtra(sh)))
				_, result, err := w.gate.Outcome(sp237Callback(id, sh.outputs[2]))
				require.NoError(t, err)
				require.True(t, result.Applied)
				o.commit()
			}
			checkQ := func() {
				checkPhase(s)
				checkFunding(qBinding, s.completed)
			}
			checkQ()
			completeQ := func(id uint32) {
				present(setupQuiescencePhase, qShards[id], qBinding, setupQuiescenceStatePrefix)
				outcome(qShards[id], 3)
				s.completed |= 1 << id
				checkQ()
			}
			for id := uint32(0); id < 3; id++ {
				if mask&(1<<id) != 0 {
					completeQ(id)
				}
			}
			if _, allowed := sp217CompletionExpected(s, "OPEN", 7); !allowed {
				o.refused("incomplete quiescence", o.ops.Open, issuer, open)
			}
			steps = 1
			for id := uint32(0); id < 3; id++ {
				if s.completed&(1<<id) == 0 {
					completeQ(id)
					steps++
				}
			}
			require.LessOrEqual(t, steps, 4)
			// All eight combinations of current owner premises, with
			// canonical sealed/quiescent and supply/position evidence.
			for facts := uint8(0); facts <= full; facts++ {
				o.admin.err, fence.err, emergency.err = unavailable, unavailable, unavailable
				if facts&1 != 0 {
					o.admin.err = nil
				}
				if facts&2 != 0 {
					fence.err = nil
				}
				if facts&4 != 0 {
					emergency.err = nil
				}
				next, allowed = sp217CompletionExpected(s, "OPEN", facts)
				if !allowed {
					o.refused("current OPEN premises", o.ops.Open, issuer, open)
				} else {
					out, err := o.run(o.ops.Open, issuer, open, 1000)
					require.NoError(t, err)
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					require.Len(t, sp232Transfers(out), 3)
				}
				checkPhase(next)
				checkFunding(qBinding, full)
			}
			o.commit()
			o.refused("OPEN is terminal for setup", o.ops.Open, issuer, open)
			o.refused("OPEN cannot return to sealed", o.ops.Seal, issuer, seal)
			checkPhase(sp217CompletionState{"OPEN", full})
		})
	}
}
