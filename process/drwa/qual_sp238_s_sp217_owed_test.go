package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
)

// SP2-17, the refusals Lane H's independent models of the setup seal (L4)
// and the initial OPEN (L5) found required and untested
// (evidence/sp2_17_models_h_20261130/L4_setup_seal/COMPARISON.md,
// L5_initial_open/COMPARISON.md), through the real processor on the setup
// half's processor world.

// S3 / O3 (owner decision 72 B): the exact valid seal and the exact valid
// open, with valid certificates, from an account that is not the issuer the
// token's consumed intent names: an ordinary denial, nothing written, nothing
// sent. The control is the same world with the sender as the issuer
// (TestQualSP238SSealFromTheOriginalTransactionLeavesTheProcessor and its
// open twin).
func TestQualSP238SSealAndOpenFromAnAccountThatIsNotTheIssuerAreDenied(t *testing.T) {
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		before := map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"}[next]
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next, issuer: bytes.Repeat([]byte{0x42}, 32)})
		require.NotEqual(t, p.r.ctx.issuer, p.r.w.tx.SndAddr, "%s: the sender is not the intent's issuer", next)
		code, err := p.r.run()
		require.NoError(t, err, next)
		require.Equal(t, vmcommon.UserError, code, "%s: an ordinary denial", next)
		require.Equal(t, sp238SLifecycle(string(p.token), 1, before), p.lifecycle(), "%s: nothing written", next)
		require.Empty(t, p.legs(), "%s: nothing sent", next)

		control := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next})
		code, err = control.r.run()
		require.NoError(t, err, next)
		require.Equal(t, vmcommon.Ok, code, "%s: the control, from the issuer", next)
	}
}

// S4 / O4 (owner decisions 70, 72, 75): the exact valid seal and open carried
// by a relayed original with the issuer as inner sender are refused before
// any lease, in the form decision 75 approved (a user error with the
// not-executable result), nothing written, nothing sent.
func TestQualSP238SRelayedSealAndOpenAreRefusedBeforeTheLease(t *testing.T) {
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		before := map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"}[next]
		closingLeaseRelayedOriginal = true
		p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next})
		closingLeaseRelayedOriginal = false
		require.NotEmpty(t, p.r.w.tx.RelayerAddr, "%s: the original is relayed", next)
		require.Equal(t, p.r.ctx.issuer, p.r.w.tx.SndAddr, "%s: its inner sender is the issuer", next)
		code, err := p.r.run()
		require.Equal(t, vmcommon.UserError, code, next)
		require.ErrorIs(t, err, process.ErrTransactionNotExecutable, next)
		require.Equal(t, sp238SLifecycle(string(p.token), 1, before), p.lifecycle(), "%s: nothing written", next)
		require.Empty(t, p.legs(), "%s: nothing sent", next)
	}
}

// S9, the metachain side (Part A L2455-2462: "A missing, uninitialized or
// malformed PositionTrackingState ... prevents SETUP_SEALED/OPEN"): a shard
// whose seal state item commits no PositionTrackingState where the closure
// plan requires one, or a malformed one, is not credited in the seal's phase,
// so the open's sources refuse. The item is planted (only a defective shard
// check could write it) and reproduced by the records shown, so the refusal
// is the metachain's own rule, not a mismatch of the evidence.
func TestQualSP238SSealCreditRefusesAMissingOrMalformedPositionTrackingState(t *testing.T) {
	o, ready, seals := sp238SSealedOps(t)
	w, token := o.m, o.i.token
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, sealed), w.sealStateKey()
	tr, err := w.origin.transition(token, "SETUP_SEALED")
	require.NoError(t, err)
	preserve := string(w.ceb.body.closurePlan) == "preserve-and-close"
	other := (w.ceb.body.supplyOriginShard + 1) % 3
	planted := func(nonce uint64, positions []byte) *sp238SSetupShard {
		return w.shard(other, nonce, func(s *sp238SSetupShard) {
			s.deliver(s.setup(false).Function(), ready[other])
			s.deliver(s.sealOwner(s.setup(false)).Function(), seals[other])
			sp238Plant(t, s.node.store, stateKey, sp226Hash(qualRecordFrame(sealed, binary.BigEndian.AppendUint32(nil, other),
				sp238SHashOrNone(nil), sp238SHashOrNone(positions))))
		})
	}
	// The control: the shard as the product seals it is credited.
	control := w.shard(other, 30, func(s *sp238SSetupShard) {
		s.deliver(s.setup(false).Function(), ready[other])
		s.deliver(s.sealOwner(s.setup(false)).Function(), seals[other])
	})
	_, held := w.sealRecords(control)
	require.Equal(t, preserve, len(held) != 0, "the plan decides whether the shard holds one")
	cases := map[string][]byte{}
	if preserve {
		cases["none, where the plan requires one"] = nil
		cases["one byte short"] = held[:len(held)-1]
		cases["one byte more"] = append(bytes.Clone(held), 0)
		cases["the record of another token"] = bytes.Replace(bytes.Clone(held), token, []byte("OTHER-abcdef"), 1)
	} else {
		cases["one, where the plan forbids it"] = sp238SPositionRecord(w.ceb)
	}
	t.Logf("SP2-18/17 S9: closure plan %s, %d cases", w.ceb.body.closurePlan, len(cases))
	nonce := uint64(31)
	for label, positions := range cases {
		s := planted(nonce, positions)
		nonce++
		w.refused(label, func() error {
			return w.present("SETUP_SEALED", s, ackKey, [][]byte{s.evidence(t, stateKey), nil, positions})
		})
	}
	require.Zero(t, w.credited(tr), "no shard credited by a refused presentation")
	require.NoError(t, w.present("SETUP_SEALED", control, ackKey, w.sealExtra(control)), "the control is credited")
	require.Equal(t, 1, w.credited(tr))
}

// DEFECTS 54 (owner decision 74, decision 1 C): the seal is refused, as an
// ordinary denial, while the metachain accumulator - the one the open reads -
// holds any open admin effect of the token; nothing is written. The control:
// the same world with the accumulator at zero and the empty root seals. The
// token-admin precondition is answered by the TEST stub in both (on a node as
// the product builds it every seal is refused before this check). This test
// was the measurement of the defect (the seal admitted) before the correction.
func TestQualSP238SASealWithAnOpenAdminEffectIsDenied(t *testing.T) {
	for _, open := range []bool{true, false} {
		o := sp238SOpsNew(t)
		w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
		require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
		require.NoError(t, o.ops.SetOpenEffects(o.effects))
		transfers := w.open("SETUP_READY_ACK")
		o.commit()
		binding := sp238SReady(t, w.ceb)
		ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(setupReadinessStatePrefix, binding)
		for id := uint32(0); id < 3; id++ {
			s := w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) })
			require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
			o.commit()
		}
		seal := [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}
		if !open {
			output, err := o.run(o.ops.Seal, issuer, seal, 1000)
			require.NoError(t, err, "the control: no open effect, the seal goes through")
			require.NotNil(t, output)
			o.commit()
			require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP_SEALED"), o.lifecycle())
			continue
		}
		accumulator := append([]byte(openEffectsPrefix), qualRecordFrame(token)...)
		sp238Put(t, o.accounts, accumulator, qualRecordFrame([]byte(openEffectsTag), token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, sp226Hash([]byte("one effect"))))
		o.commit()
		asked := o.admin.asked
		o.refused("a seal while one admin effect of the token is open", o.ops.Seal, issuer, seal)
		require.Greater(t, o.admin.asked, asked, "the other seal guards still run")
		require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP"), o.lifecycle())
	}
}

// DEFECTS 54 through the processor: the same refusal is an ordinary denial of
// the transaction (a user error, no processor error), nothing written or sent.
func TestQualSP238SASealWithAnOpenAdminEffectIsAnOrdinaryDenial(t *testing.T) {
	p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: "SETUP_SEALED"})
	accumulator := append([]byte(openEffectsPrefix), qualRecordFrame(p.token)...)
	sp238Put(t, p.r.w.store, accumulator, qualRecordFrame([]byte(openEffectsTag), p.token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, sp226Hash([]byte("one effect"))))
	code, err := p.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Equal(t, sp238SLifecycle(string(p.token), 1, "SETUP"), p.lifecycle())
	require.Empty(t, p.legs())
}
