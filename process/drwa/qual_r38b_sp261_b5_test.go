package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualR38bSP261B5RoleMatrix(t *testing.T) {
	// The role order and disposition codes are from the approved
	// REVOKE_LAST_USE.tsv. Both static Meta rows refuse as a whole under O02.
	roles := []string{
		vmcommon.ESDTRoleBurnForAll, core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint, core.ESDTRoleModifyCreator,
		core.ESDTRoleModifyRoyalties, core.ESDTRoleNFTAddQuantity, core.ESDTRoleNFTAddURI, core.ESDTRoleNFTBurn,
		core.ESDTRoleNFTCreate, core.ESDTRoleNFTCreateMultiShard, core.ESDTRoleNFTRecreate, core.ESDTRoleNFTUpdate,
		core.ESDTRoleNFTUpdateAttributes, core.ESDTRoleSetNewURI, core.ESDTRoleTransfer,
	}
	want := map[byte]terminalAdminRoleRule{
		'-': terminalRoleUnavailable, 'r': terminalRoleRevoke, 'z': terminalRoleRevokeAfterZeroSupply, 's': terminalRoleStopCreate,
	}
	for _, row := range []struct {
		family         core.ESDTType
		burn, preserve string
	}{
		{core.Fungible, "-zr------------", "-rr------------"},
		{core.NonFungibleV2, "---rr-rzs-rrrr-", "---rr-rrs-rrrr-"},
		{core.SemiFungible, "-----r-zs------", "-----r-rs------"},
		{core.MetaFungible, "---------------", "---------------"},
		{core.DynamicNFT, "---rr-rzs-rrrr-", "---rr-rrs-rrrr-"},
		{core.DynamicSFT, "---rrrrzs-rrrr-", "---rrrrrs-rrrr-"},
		{core.DynamicMeta, "---rrrrzs-rrrr-", "---rrrrrs-rrrr-"},
	} {
		for _, profile := range []struct{ name, rules string }{
			{syntheticBurnAndRetire, row.burn}, {syntheticPreserveAndClose, row.preserve},
		} {
			require.Len(t, profile.rules, len(roles))
			t.Run(profile.name+"/"+row.family.String(), func(t *testing.T) {
				for i, role := range roles {
					t.Run(role, func(t *testing.T) {
						require.Equal(t, want[profile.rules[i]], terminalRoleRule(row.family, profile.name, role))
					})
				}
			})
		}
	}
	require.Equal(t, terminalRoleUnavailable, terminalRoleRule(core.Fungible, syntheticBurnAndRetire, "unknown"))
	require.Equal(t, terminalRoleUnavailable, terminalRoleRule(core.Fungible, "", core.ESDTRoleLocalBurn))
	require.Equal(t, terminalRoleUnavailable, terminalRoleRule(core.ESDTType(255), syntheticBurnAndRetire, core.ESDTRoleNFTBurn))
}

func qualR38bTerminalPlan(profile string) (terminalAdminPlan, terminalAdminPlanSource) {
	digest := func(value byte) []byte { return bytes.Repeat([]byte{value}, common.HashSize) }
	first, second := digest(1), digest(2)
	plan := terminalAdminPlan{
		token: []byte("TOKEN-abcdef"), cebEpoch: 2, cebHash: digest(3), semanticsHash: digest(4),
		family: core.DynamicSFT, profile: profile, sourceHash: digest(5), terminalHash: digest(8),
		steps: []terminalAdminPlanStep{
			{role: core.ESDTRoleNFTAddQuantity, subjects: [][]byte{second}, operation: core.BuiltInFunctionUnSetESDTRole, gas: 1,
				predecessor: digest(5), result: digest(6), acks: []AdminEffectLeg{{Target: second, Shard: 0, Predecessor: digest(11), Result: digest(12)}}},
			{role: core.ESDTRoleNFTCreate, subjects: [][]byte{first}, operation: "stopNFTCreate", gas: 2,
				predecessor: digest(6), result: digest(7), acks: []AdminEffectLeg{
					{Target: first, Shard: 1, Predecessor: digest(15), Result: digest(16)},
				}},
			{role: core.ESDTRoleNFTBurn, subjects: [][]byte{first}, operation: core.BuiltInFunctionUnSetESDTRole, gas: 1,
				predecessor: digest(7), result: digest(8), acks: []AdminEffectLeg{{Target: first, Shard: 1, Predecessor: digest(17), Result: digest(18)}}},
		},
	}
	source := terminalAdminPlanSource{
		token: plan.token, cebEpoch: plan.cebEpoch, cebHash: plan.cebHash, semanticsHash: plan.semanticsHash, profile: profile,
		adminHash: plan.sourceHash, manager: ReservedManagerAddress(), maxSteps: 3, maxGas: 4, shards: 2, creationRegrantGuard: true,
		shardOf: func(address []byte) uint32 { return uint32(address[0] % 2) },
		record: vm.DRWATokenAdminRecord{
			Owner: ReservedManagerAddress(), TokenType: []byte(core.DynamicSFTESDT), CanAddSpecialRoles: true, CanTransferNFTCreateRole: true,
			Roles: []vm.DRWATokenRoleHolder{
				{Address: first, Roles: [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn)}},
				{Address: second, Roles: [][]byte{[]byte(core.ESDTRoleNFTAddQuantity)}},
			},
		},
	}
	return plan, source
}

// Populate a coherent active inventory and a matching stop plan so the
// refusal depends on creator cardinality rather than a stale plan or ACK.
func qualR38bAddSecondCreator(plan *terminalAdminPlan, source *terminalAdminPlanSource, prefix byte) {
	holder := &source.record.Roles[1]
	holder.Address = bytes.Repeat([]byte{prefix}, common.HashSize)
	holder.Roles = append(holder.Roles, []byte(core.ESDTRoleNFTCreate))
	newACK := AdminEffectLeg{
		Target: holder.Address, Shard: source.shardOf(holder.Address),
		Predecessor: bytes.Repeat([]byte{13}, common.HashSize), Result: bytes.Repeat([]byte{14}, common.HashSize),
	}
	revoke := &plan.steps[0]
	revoke.subjects[0] = holder.Address
	revoke.acks[0].Target, revoke.acks[0].Shard = newACK.Target, newACK.Shard
	stop := &plan.steps[1]
	stop.subjects = append(stop.subjects, holder.Address)
	if newACK.Shard < stop.acks[0].Shard {
		stop.acks = append([]AdminEffectLeg{newACK}, stop.acks...)
	} else {
		stop.acks = append(stop.acks, newACK)
	}
}

func TestQualR38bSP261B5PlanIdentity(t *testing.T) {
	t.Run("matching nonreserved manager", func(t *testing.T) {
		plan, source := qualR38bTerminalPlan(syntheticBurnAndRetire)
		require.NoError(t, plan.validate(source))
		source.manager = bytes.Repeat([]byte{9}, common.HashSize)
		source.record.Owner = bytes.Clone(source.manager)
		require.ErrorIs(t, plan.validate(source), errTerminalAdminPlan)
	})
	for _, tc := range []struct {
		name   string
		prefix byte
	}{
		{"creators on different shards", 2},
		{"two creators on one shard", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, source := qualR38bTerminalPlan(syntheticBurnAndRetire)
			require.NoError(t, plan.validate(source))
			qualR38bAddSecondCreator(&plan, &source, tc.prefix)
			require.ErrorIs(t, plan.validate(source), errTerminalAdminPlan)
		})
	}
}

func TestQualR38bSP261B5Plan(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			plan, source := qualR38bTerminalPlan(profile)
			require.NoError(t, plan.validate(source))
		})
	}
	for _, tc := range []struct {
		name  string
		alter func(*terminalAdminPlan, *terminalAdminPlanSource)
	}{
		{"stale source hash", func(p *terminalAdminPlan, s *terminalAdminPlanSource) { s.adminHash = p.terminalHash }},
		{"wrong CEB", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.cebEpoch++ }},
		{"different immutable closure", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.profile = syntheticPreserveAndClose }},
		{"different terminal semantics", func(p *terminalAdminPlan, s *terminalAdminPlanSource) { s.semanticsHash = p.terminalHash }},
		{"wrong manager", func(p *terminalAdminPlan, s *terminalAdminPlanSource) { s.manager = p.terminalHash }},
		{"wrong immutable manager properties", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.record.CanPause = true }},
		{"static Meta held", func(p *terminalAdminPlan, s *terminalAdminPlanSource) {
			p.family, s.record.TokenType = core.MetaFungible, []byte(core.MetaESDT)
		}},
		{"forbidden transfer grant", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) {
			s.record.Roles[0].Roles = append(s.record.Roles[0].Roles, []byte(core.ESDTRoleTransfer))
		}},
		{"inapplicable grant", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) {
			s.record.Roles[0].Roles = append(s.record.Roles[0].Roles, []byte(core.ESDTRoleLocalBurn))
		}},
		{"duplicate grant", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) {
			s.record.Roles[0].Roles = append(s.record.Roles[0].Roles, []byte(core.ESDTRoleNFTBurn))
		}},
		{"wrong generic revoke operation", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[0].operation = core.BuiltInFunctionSetESDTRole
		}},
		{"generic revoke with two subjects", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[0].subjects = append(p.steps[0].subjects, p.steps[1].subjects[0])
		}},
		{"unavailable role in plan step", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[0].role = core.ESDTRoleTransfer
		}},
		{"malformed holder address", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) {
			s.record.Roles[0].Address = s.record.Roles[0].Address[:common.HashSize-1]
		}},
		{"missing removal with matching final hash", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps = p.steps[:2]
			p.terminalHash = p.steps[1].result
		}},
		{"unassigned holder", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[0].subjects = p.steps[2].subjects
		}},
		{"wrong previous hash", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) { p.steps[1].predecessor = p.sourceHash }},
		{"wrong final expected hash", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) { p.terminalHash = p.sourceHash }},
		{"missing former holder", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[1].subjects, p.steps[1].acks = nil, nil
		}},
		{"substituted native creation subject", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[1].subjects[0] = p.steps[0].subjects[0]
		}},
		{"missing ACK", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) { p.steps[1].acks = nil }},
		{"wrong ACK receiver", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[0].acks[0].Target = p.steps[2].subjects[0]
		}},
		{"wrong ACK shard", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) { p.steps[0].acks[0].Shard++ }},
		{"shared unset cannot permanently stop creation", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) {
			p.steps[1].operation = core.BuiltInFunctionUnSetESDTRole
		}},
		{"missing regrant guard", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.creationRegrantGuard = false }},
		{"stop bit alone is insufficient", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.record.NFTCreateStopped = true }},
		{"step budget", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.maxSteps-- }},
		{"gas budget", func(_ *terminalAdminPlan, s *terminalAdminPlanSource) { s.maxGas-- }},
		{"unmeasured gas", func(p *terminalAdminPlan, _ *terminalAdminPlanSource) { p.steps[2].gas = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, source := qualR38bTerminalPlan(syntheticBurnAndRetire)
			tc.alter(&plan, &source)
			require.ErrorIs(t, plan.validate(source), errTerminalAdminPlan)
		})
	}
	t.Run("already stopped requires authenticated proof", func(t *testing.T) {
		plan, source := qualR38bTerminalPlan(syntheticBurnAndRetire)
		plan.steps = append(plan.steps[:1], plan.steps[2])
		plan.steps[1].predecessor = plan.steps[0].result
		for i := range source.record.Roles {
			holder := &source.record.Roles[i]
			role := core.ESDTRoleNFTBurn
			if i == 1 {
				role = core.ESDTRoleNFTAddQuantity
			}
			holder.Roles = [][]byte{[]byte(role)}
		}
		source.record.NFTCreateStopped = true
		require.ErrorIs(t, plan.validate(source), errTerminalAdminPlan)
		source.priorCreationStopProof = true
		require.NoError(t, plan.validate(source))
	})
}

func TestQualR38bSP261B5ACKOrder(t *testing.T) {
	// Test the generic two-leg ACK validator separately from the
	// single-creator inventory and its one-address stop plan.
	plan, source := qualR38bTerminalPlan(syntheticBurnAndRetire)
	first, second := plan.steps[0].acks[0], plan.steps[2].acks[0]
	holders := func() map[string]struct{} {
		return map[string]struct{}{string(first.Target): {}, string(second.Target): {}}
	}
	step := terminalAdminPlanStep{subjects: [][]byte{first.Target, second.Target}, acks: []AdminEffectLeg{first, second}}
	require.True(t, step.consumeAssignments(holders(), source))
	step.acks[0], step.acks[1] = step.acks[1], step.acks[0]
	require.False(t, step.consumeAssignments(holders(), source))
}

func TestQualR38bSP261B5LastUse(t *testing.T) {
	for _, tc := range []struct {
		name, profile, role string
		family              core.ESDTType
		supplyReads         int
		refuse              bool
	}{
		{"burn needs zero", syntheticBurnAndRetire, core.ESDTRoleNFTBurn, core.DynamicSFT, 1, true},
		{"preserve does not need zero", syntheticPreserveAndClose, core.ESDTRoleNFTBurn, core.DynamicSFT, 0, false},
		{"creation stop has independent last use", syntheticBurnAndRetire, core.ESDTRoleNFTCreate, core.DynamicSFT, 0, false},
		{"metadata not eligible on SFT", syntheticBurnAndRetire, core.ESDTRoleNFTUpdateAttributes, core.SemiFungible, 0, true},
		{"forbidden transfer", syntheticBurnAndRetire, core.ESDTRoleTransfer, core.Fungible, 0, true},
		{"static Meta hold also applies to burn", syntheticBurnAndRetire, core.ESDTRoleNFTBurn, core.MetaFungible, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, fixture := qualR50TerminalFixture(t, core.Fungible, tc.profile)
			hash := roots.codec.hasher.Compute
			head := fixture.head
			head.family, head.lifecycle = tc.family, "WIND_DOWN"
			head.binding.Action = hash("TEST ONLY retirement action")
			step := terminalAdminLastUseStep{binding: head.binding, planHash: hash("TEST ONLY plan digest"),
				semanticsHash: head.semanticsHash, capability: tc.role}
			source := &qualR50TerminalWork{
				work: terminalAdminCapabilityWork{binding: step.binding, planHash: step.planHash, semanticsHash: step.semanticsHash,
					capability: tc.role, complete: true, workCommitment: hash("TEST ONLY complete use")},
				supply: verifiedOriginSupplyState{binding: step.binding, origin: head.origin, hash: hash("TEST ONLY supply"),
					family: head.family, liveSupply: big.NewInt(1)},
			}
			err := readTerminalAdminLastUse(head, step, source)
			require.Equal(t, tc.supplyReads, source.supplyReads)
			if tc.refuse {
				require.ErrorIs(t, err, errTerminalAdminLastUse)
			} else {
				require.NoError(t, err)
				source.work.complete = false
				require.ErrorIs(t, readTerminalAdminLastUse(head, step, source), errTerminalAdminLastUse)
			}
		})
	}
}
