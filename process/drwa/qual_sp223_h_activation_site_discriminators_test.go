package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Finding TA-SP2-23-1-2 of the Claude audit of SP2-23, at the site the audit
// mutated: the ACTIVATION's own check of the bootstrap-readiness transition
// it is handed (activateFromReadinessOwned; the seven conditions are today in
// RegistrationIntentOwner.matchesBootstrapReadiness, which registration's
// create also calls). The audit's seven mutants (M18, M19, M20, M43, M38,
// M41, M42) survived there. The tests that kill their re-expressed forms
// today do so through registration's caller; this test is the activation's:
// activateFromReadinessOwned is handed the token's own transition altered in
// exactly ONE discriminator - the action, the digest, the version, the
// family, the phase, the number of shards, the order of shards - and must
// refuse with errActivationRecord, the activation's own error for a
// transition that is not its bootstrap readiness, having written nothing.
//
// The world is READY: the bootstrap phase acknowledged by every shard and
// the burn readiness complete (the steps of Lane E's readiness-route test),
// so that the token's own transition ACTIVATES - the control at the end of
// every case. The identity of the error is the point: without the check an
// altered transition is still refused, later and for another reason (measured
// with the check removed: errConvergence for each of the seven), which is why
// the audit's mutants survived a test of "an error is returned".
// sp223HReady brings Lane E's readiness-route world to the state in which
// the token's own transition activates: the phase acknowledged by every
// shard, the burn readiness opened, applied and acknowledged on every shard.
func sp223HReady(t *testing.T, c *closingEActivation) {
	t.Helper()
	token := []byte(closingEToken)
	for shard := uint32(0); shard < 3; shard++ {
		ack := sp223Acknowledge(t, shard, 40+uint64(shard), c.binding)
		c.w.meta.block.hash, c.w.meta.block.header = ack.f.bHash, ack.f.w.Consumer
		require.NoError(t, c.records.acknowledge(c.tr, shard, ack.origin, ack.evidence(t, c.binding)))
	}
	var legs []vmcommon.OutputTransfer
	require.NoError(t, c.inBlock(func() error {
		output := &vmcommon.VMOutput{}
		_, err := c.readiness.Open(output, BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
			Origin: c.w.hash("registration"), Binding: "CURRENT_CEB", Epoch: 2}, 100000)
		legs = sp232Transfers(output)
		return err
	}))
	require.Len(t, legs, 3)
	ids, err := c.readiness.Effects(token)
	require.NoError(t, err)
	for _, shard := range []uint32{1, 2, 0} {
		_, err = c.w.shards[shard].deliver(legs[shard])
		require.NoError(t, err)
		c.w.shards[shard].settle()
		evidence := c.w.evidence(c.w.shards[shard], ids[0], shard)
		require.NoError(t, c.inBlock(func() error {
			_, ackErr := c.w.effects.Acknowledge(ids[0], shard, evidence, 35)
			return ackErr
		}))
	}
}

func TestQualSP223ActivationRefusesATransitionAlteredInOneDiscriminator(t *testing.T) {
	flip := func(b []byte) []byte {
		out := bytes.Clone(b)
		out[0] ^= 0xff
		return out
	}
	for label, alter := range map[string]func(tr *convergenceTransition){
		"another action":       func(tr *convergenceTransition) { tr.action = flip(tr.action) },
		"another digest":       func(tr *convergenceTransition) { tr.digest = flip(tr.digest) },
		"another version":      func(tr *convergenceTransition) { tr.version = 2 },
		"another family":       func(tr *convergenceTransition) { tr.context.family = []byte(ConvergenceFamilySetup) },
		"another phase":        func(tr *convergenceTransition) { tr.context.phase = []byte("SETUP_READY_ACK") },
		"one shard fewer":      func(tr *convergenceTransition) { tr.shards = tr.shards[:len(tr.shards)-1] },
		"the shards reordered": func(tr *convergenceTransition) { tr.shards = []uint32{0, 2, 1} },
		"no context":           func(tr *convergenceTransition) { tr.context = nil },
	} {
		c := closingEActivationNew(t)
		sp223HReady(t, c)
		own := c.tr
		context := *c.tr.context
		c.tr.context = &context
		c.tr.shards = append([]uint32(nil), c.tr.shards...)
		alter(&c.tr)
		deny := c.activationRecord()
		root, journal := qualSP224State(t, c.f.store)
		asked := c.x.h.calls

		err := c.activate()
		require.ErrorIs(t, err, errActivationRecord, "%s: the activation's own refusal", label)
		require.NotErrorIs(t, err, errConvergence, "%s: not the phase's refusal", label)
		require.Equal(t, asked, c.x.h.calls, "%s: the activation host is not asked", label)
		require.Equal(t, deny, c.activationRecord(), "%s: still BootstrapDeny", label)
		afterRoot, afterJournal := qualSP224State(t, c.f.store)
		require.Equal(t, root, afterRoot, "%s: nothing written", label)
		require.Equal(t, journal, afterJournal, "%s: the journal is where it was", label)

		// The control: the same ready world with the token's own transition
		// activates.
		c.tr = own
		require.NoError(t, c.activate(), "%s: the own transition activates", label)
		record, err := c.f.owner.records.unframe(c.activationRecord(), 4)
		require.NoError(t, err)
		require.Equal(t, []byte("Active"), record[2], label)
	}
}
