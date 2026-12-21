package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// covSixRetainedPlan stands in for the selected retained-plan decoder. It
// returns a fixed plan and records the exact retained GAS payload it reads.
type covSixRetainedPlan struct {
	plan      terminalAdminPlan
	source    terminalAdminPlanSource
	canonical ConvergenceBinding
	reads     int
	payload   []byte
}

func (s *covSixRetainedPlan) IsInterfaceNil() bool { return s == nil }
func (s *covSixRetainedPlan) ReadRetainedTerminalPlan(_, _, payload []byte) (terminalAdminPlan, terminalAdminPlanSource, ConvergenceBinding, error) {
	s.reads++
	s.payload = bytes.Clone(payload)
	return s.plan, s.source, s.canonical, nil
}

// covSixFungiblePlan is a valid one-step B5 plan for the fixture's terminal
// head: the only remaining role holder loses LocalMint, which both synthetic
// fungible profiles revoke.
func covSixFungiblePlan(head terminalReadbackHead) (terminalAdminPlan, terminalAdminPlanSource) {
	digest := func(value byte) []byte { return bytes.Repeat([]byte{value}, common.HashSize) }
	holder := digest(7)
	plan := terminalAdminPlan{token: bytes.Clone(head.binding.Token), cebEpoch: head.binding.CEBEpoch,
		cebHash: bytes.Clone(head.binding.CEBHash), semanticsHash: bytes.Clone(head.semanticsHash), family: head.family,
		profile: head.profile, sourceHash: digest(5), terminalHash: digest(6),
		steps: []terminalAdminPlanStep{{role: core.ESDTRoleLocalMint, subjects: [][]byte{holder},
			operation: core.BuiltInFunctionUnSetESDTRole, gas: 1, predecessor: digest(5), result: digest(6),
			acks: []AdminEffectLeg{{Target: holder, Shard: 0, Predecessor: digest(11), Result: digest(12)}}}}}
	source := terminalAdminPlanSource{token: plan.token, cebEpoch: plan.cebEpoch, cebHash: plan.cebHash,
		semanticsHash: plan.semanticsHash, profile: plan.profile, adminHash: plan.sourceHash,
		manager: ReservedManagerAddress(), maxSteps: 1, maxGas: 1, shards: 2,
		shardOf: func([]byte) uint32 { return 0 },
		record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: []byte(core.FungibleESDT),
			CanAddSpecialRoles: true, Roles: []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}}}}}
	return plan, source
}

// The terminal attestation is admitted only when the in-progress retained
// RETIRE_PROGRAM GAS, its retained plan, the canonical terminal head and every
// shard's terminal evidence agree. Each disagreement is refused.
func TestQualClaudeSixTerminalReaderJoinsPlanHeadAndShardEvidence(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			f, commit, source, id := qualR50RetirementCommitFixture(t, profile)
			head := source.head
			plan, planSource := covSixFungiblePlan(head)
			require.NoError(t, plan.validate(planSource))
			action, err := f.g.readRetirementSingleton(f.p.token, id)
			require.NoError(t, err)
			require.Equal(t, "IN_PROGRESS", action.status)
			b := ConvergenceBinding{Family: []byte(ConvergenceFamilyRetirement), Phase: []byte("TERMINAL_ATTESTATION"),
				Token: bytes.Clone(f.p.token), Action: bytes.Clone(id), Digest: bytes.Clone(action.digest),
				Target: bytes.Clone(head.binding.CEBHash), Version: head.binding.CEBEpoch}
			retained := &covSixRetainedPlan{plan: plan, source: planSource, canonical: b}
			reader, err := newNativeTerminalRetirementReader(f.g, commit.roots, retained, source)
			require.NoError(t, err)

			require.NoError(t, reader.verify(b))
			require.Equal(t, 1, retained.reads)
			require.Equal(t, action.proposal.payload, retained.payload, "the retained GAS payload reaches the plan decoder")

			refused := func(name string, binding ConvergenceBinding, edit func(), undo func()) {
				t.Helper()
				edit()
				require.ErrorIs(t, reader.verify(binding), ErrNativeConvergenceFamilyUnavailable, name)
				undo()
				require.NoError(t, reader.verify(b), "%s: restored inputs are admitted again", name)
			}

			wrongDigest := b
			wrongDigest.Digest = bytes.Repeat([]byte{0x42}, len(b.Digest))
			before := retained.reads
			require.ErrorIs(t, reader.verify(wrongDigest), ErrNativeConvergenceFamilyUnavailable)
			require.Equal(t, before, retained.reads, "a binding naming another GAS digest never reaches the plan")

			otherPhase := b
			otherPhase.Phase = []byte("WIND_DOWN_SEALED")
			require.ErrorIs(t, reader.verify(otherPhase), ErrNativeConvergenceFamilyUnavailable)

			refused("canonical binding differs", b, func() { retained.canonical.Version++ }, func() { retained.canonical.Version-- })
			refused("invalid retained plan", b, func() { retained.source.maxGas = 0 }, func() { retained.source.maxGas = 1 })
			refused("plan for another CEB epoch", b, func() {
				retained.plan.cebEpoch++
				retained.source.cebEpoch++
			}, func() {
				retained.plan.cebEpoch--
				retained.source.cebEpoch--
			})
			otherSemantics := bytes.Repeat([]byte{0x24}, common.HashSize)
			refused("plan semantics differ from the terminal head", b, func() {
				retained.plan.semanticsHash, retained.source.semanticsHash = otherSemantics, otherSemantics
			}, func() {
				retained.plan.semanticsHash, retained.source.semanticsHash = plan.semanticsHash, plan.semanticsHash
			})
			refused("terminal head not sealed", b, func() { source.head.lifecycle = "WIND_DOWN" }, func() { source.head.lifecycle = head.lifecycle })
			refused("terminal head names another action", b, func() {
				source.head.binding.Action = bytes.Repeat([]byte{0x11}, len(id))
			}, func() { source.head.binding.Action = head.binding.Action })
			shard0 := source.shards[0]
			refused("an execution shard still has open positions", b, func() {
				changed := shard0
				changed.openCount = 1
				source.shards[0] = changed
			}, func() { source.shards[0] = shard0 })
			refused("a shard attestation is missing", b, func() { delete(source.shards, 0) }, func() { source.shards[0] = shard0 })
		})
	}
}
