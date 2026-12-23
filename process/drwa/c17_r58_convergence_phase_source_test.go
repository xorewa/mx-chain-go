package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type c17RetirementPhaseFixture struct {
	f       *qualGovernedActionFixture
	owner   *NativeConvergenceRecordOwner
	plan    *x71RetainedPlanSelection
	binding ConvergenceBinding
	id      []byte
}

// c17RetirementPhaseNew is the X71 retained-retirement fixture: one live
// RETIRE_PROGRAM action and its retained terminal plan binding.
func c17RetirementPhaseNew(t *testing.T, shards uint32) *c17RetirementPhaseFixture {
	t.Helper()
	f, commit, source, id := qualR50RetirementCommitFixture(t, syntheticBurnAndRetire)
	gate := &LocalDependencyGate{codec: f.g.codec, current: &currentLocalDependencies{}}
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyRetirement, gate, shards)
	require.NoError(t, err)
	action, err := f.g.readRetirementSingleton(f.p.token, id)
	require.NoError(t, err)
	binding := ConvergenceBinding{Family: []byte(ConvergenceFamilyRetirement), Phase: []byte("TERMINAL_ATTESTATION"),
		Token: bytes.Clone(f.p.token), Action: bytes.Clone(id), Digest: bytes.Clone(action.digest),
		Lineage: bytes.Clone(id), Predecessor: bytes.Clone(action.digest)}
	plan := &x71RetainedPlanSelection{binding: binding}
	owner.retirement, err = newNativeTerminalRetirementReader(f.g, commit.roots, plan, source)
	require.NoError(t, err)
	return &c17RetirementPhaseFixture{f: f, owner: owner, plan: plan, binding: binding, id: id}
}

func (c *c17RetirementPhaseFixture) putLive(t *testing.T, members []governedActionMember) {
	t.Helper()
	key, err := c.f.g.key("active", c.f.g.domain, c.f.p.token)
	require.NoError(t, err)
	value, err := c.f.g.aggregate(members)
	require.NoError(t, err)
	qualRecordPut(t, c.f.s, key, value)
}

func (c *c17RetirementPhaseFixture) source() *nativeConvergencePhaseSource {
	return &nativeConvergencePhaseSource{owner: c.owner, phase: "TERMINAL_ATTESTATION"}
}

// C17 R58: the retirement family has a transition only while exactly one
// live RETIRE_PROGRAM action holds the token. No live action, two live
// actions, or a live member that is not the in-progress retirement record
// are deterministic refusals of the family source, never a node stop.
func TestC17R58RetirementPhaseSourceRequiresTheOneLiveRetirement(t *testing.T) {
	t.Run("control", func(t *testing.T) {
		c := c17RetirementPhaseNew(t, 3)
		got, err := c.owner.retirementTransition(c.f.p.token, "TERMINAL_ATTESTATION")
		require.NoError(t, err)
		require.Equal(t, c.id, got.action)
	})
	t.Run("no live action", func(t *testing.T) {
		c := c17RetirementPhaseNew(t, 3)
		c.putLive(t, nil)
		_, err := c.owner.retirementTransition(c.f.p.token, "TERMINAL_ATTESTATION")
		require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
		_, err = c.source().phaseTransition(c.f.p.token)
		require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("two live actions", func(t *testing.T) {
		c := c17RetirementPhaseNew(t, 3)
		live, err := c.f.g.liveTokenActions(c.f.p.token)
		require.NoError(t, err)
		require.Len(t, live.members, 1)
		other := governedActionMember{id: bytes.Repeat([]byte{0xff}, len(c.id)), protected: live.members[0].protected}
		if bytes.Compare(other.id, live.members[0].id) <= 0 {
			other.id = make([]byte, len(c.id))
			c.putLive(t, []governedActionMember{other, live.members[0]})
		} else {
			c.putLive(t, []governedActionMember{live.members[0], other})
		}
		_, err = c.owner.retirementTransition(c.f.p.token, "TERMINAL_ATTESTATION")
		require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("the live member is not the retirement record", func(t *testing.T) {
		c := c17RetirementPhaseNew(t, 3)
		live, err := c.f.g.liveTokenActions(c.f.p.token)
		require.NoError(t, err)
		unknown := governedActionMember{id: c.f.g.codec.hasher.Compute("C17 unknown live action"), protected: live.members[0].protected}
		c.putLive(t, []governedActionMember{unknown})
		_, err = c.owner.retirementTransition(c.f.p.token, "TERMINAL_ATTESTATION")
		require.ErrorIs(t, err, errTerminalEvidenceReadback)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		_, err = c.source().phaseTransition(c.f.p.token)
		require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
	})
}

// C17 R58: a retained plan binding is re-encoded and verified before the
// family source returns it. A binding without a canonical target, or whose
// committed shard set is unordered or names the metachain, is refused; so is
// an all-shard default set that cannot be framed in one record.
func TestC17R58PhaseSourceRefusesNonCanonicalRetainedBinding(t *testing.T) {
	hash := func(c *c17RetirementPhaseFixture, s string) []byte { return c.f.g.codec.hasher.Compute(s) }
	complete := func(c *c17RetirementPhaseFixture) ConvergenceBinding {
		b := c.binding
		b.Target, b.Dependencies, b.RequiredSet = hash(c, "C17 target"), hash(c, "C17 dependencies"), hash(c, "C17 required set")
		return b
	}
	for name, mutate := range map[string]func(*c17RetirementPhaseFixture, *ConvergenceBinding){
		"no target":          func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Target = nil },
		"unordered shards":   func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Shards = []uint32{2, 1} },
		"repeated shard":     func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Shards = []uint32{1, 1} },
		"metachain shard":    func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Shards = []uint32{0, 0xFFFFFFFF} },
		"more than required": func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Shards = []uint32{0, 1, 2, 3} },
		"other required set": func(c *c17RetirementPhaseFixture, b *ConvergenceBinding) { b.Shards = []uint32{0, 1, 2} },
	} {
		t.Run(name, func(t *testing.T) {
			c := c17RetirementPhaseNew(t, 3)
			b := complete(c)
			mutate(c, &b)
			c.plan.binding = b
			_, err := c.owner.retirementTransition(c.f.p.token, "TERMINAL_ATTESTATION")
			require.NoError(t, err, "the retained binding itself is the family's selected record")
			_, err = c.source().phaseTransition(c.f.p.token)
			require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		})
	}
	t.Run("an all-shard default set over one record", func(t *testing.T) {
		shards := uint32(c17RetirementPhaseNew(t, 3).f.g.codec.maxBytes/6 + 1)
		c := c17RetirementPhaseNew(t, shards)
		c.plan.binding = complete(c)
		_, err := c.source().phaseTransition(c.f.p.token)
		require.Same(t, ErrNativeConvergenceFamilyUnavailable, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
}

// C17 R58: a CEB DRWAQuiescenceAck source whose requalification head cannot
// supply that phase (a deterministic absence) is the recovery flow's CLOSED
// head instead. The selected transition is the recovery head's own lineage
// and receipt; a recovery head in another phase is refused deterministically.
func TestC17R58CEBQuiescenceSourceFallsBackToTheRecoveryHead(t *testing.T) {
	r := newQualRecovery(t, "OPEN", scopedPA)
	r.startRecovery()
	token := r.genesis.body.token
	owner, err := NewNativeConvergenceRecordOwner(ConvergenceFamilyCEB, r.owner.gate, 3)
	require.NoError(t, err)
	source := &nativeConvergencePhaseSource{owner: owner, phase: "DRWAQuiescenceAck"}
	_, err = owner.requalificationTransition(token, "DRWAQuiescenceAck")
	require.Error(t, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "precondition: the requalification head cannot supply the phase")

	_, err = source.phaseTransition(token)
	require.Same(t, ErrNativeConvergenceFamilyUnavailable, err, "a recovery head before CLOSED is no quiescence source")

	prior, receipt := r.phaseRecovery("CLOSED", false)
	require.NoError(t, r.p.advance(r.ctx, token, r.action, "CLOSED", receipt, qualRequalEvidence(), prior))
	head := r.headRecovery()
	require.Equal(t, "CLOSED", head.phase)
	got, err := source.phaseTransition(token)
	require.NoError(t, err)
	require.Equal(t, head.action, got.action)
	require.Equal(t, head.digest, got.digest)
	require.Equal(t, []byte(ConvergenceFamilyCEB), got.context.family)
	require.Equal(t, []byte("DRWAQuiescenceAck"), got.context.phase)
	require.Equal(t, head.action, got.context.lineage)
	require.Equal(t, head.receipt, got.context.predecessor)
	require.Equal(t, []uint32{0, 1, 2}, got.shards)
}
