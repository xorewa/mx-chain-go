package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 73 (LEAD 73, decided R2 by Claude A: Part A's pending-leg
// candidate, L3298-3300), SP2-32's owed classification - Part A L3314:
// "Classify transient versus permanent rejection and the circumstances under
// which the unchanged immutable leg can become eligible again" - and L3316's
// tests, each through Redrive. The build has no rejection outcome: a refused
// leg leaves the OpenEffect pending with no bit and its funding with no
// outcome ("silence is not proof of rejection", L3292); the same retained leg
// is redriven, and the destination evaluates it again against its state.
//
// The destination's refusals of an authenticated canonical leg (after
// VerifyCanonical; adminEffectDestination.go ValidateLocal and
// adminCarrier.prepareApply), by class:
//   TRANSIENT - eligible again when the shard's state progresses:
//     - the token is not a member of this shard's registry (the registry
//       delta not yet applied): when the member is applied;
//     - the token's type is not materialized on this shard: when the
//       shard's global item holds the family's type;
//     - the local binding (or the lifecycle seal) is not held: when the
//       shard holds it;
//     - the carrier brought less than the retained destination work (not
//       produced by a canonical emission, which reserves it; a redrive
//       carries it in full).
//   CONDITIONAL - eligible again only if the target returns to EXACTLY the
//     envelope's predecessor state:
//     - the target's state is not the predecessor (another change came
//       first).
//   PERMANENT - the unchanged immutable leg never becomes eligible:
//     - the envelope's own content: an operation or inner effect outside the
//       closed set, an inner effect not naming the token, a target that is
//       not the effect's locus on this shard (a contract or system address,
//       another shard), a creator successor that is not another plain
//       account; the native effect's result differing from the envelope's.
//   NOT A REJECTION - an applied leg delivered again: the same answer, no
//     second mutation (and, once the target moved on, a refusal that cannot
//     regress the applied item the Acknowledge reads).

func sp238ELegInput(t *testing.T, s *sp232Shard, transfer vmcommon.OutputTransfer) *vmcommon.ContractCallInput {
	return sp232Input(t, registryDeltaSystemAddress(s.id), transfer, "leg result hash")
}

// sp238EGrantOf is the request of a role grant of token to target on shard,
// from no roles to exactly role.
func sp238EGrantOf(w *sp232World, shard uint32, token string, target []byte, role string) AdminEffectRequest {
	roles := func(r ...string) []byte {
		return w.stateHash(target, append([]byte(adminRolesKeyPrefix), token...), sp232Roles(r...),
			append([]byte(adminNonceKeyPrefix), token...), nil)
	}
	return AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: w.hash("protected origin execution"),
		TokenID: []byte(token), TokenType: []byte(core.FungibleESDT), Binding: "CURRENT_CEB", Epoch: 2,
		Payload: sp232Payload(core.BuiltInFunctionSetESDTRole, []byte(token), []byte(role)),
		Legs:    []AdminEffectLeg{{Shard: shard, Target: target, Predecessor: roles(), Result: roles(role)}}}
}

// sp238EPending requires the effect pending: open, no bit, no outcome.
func sp238EPending(t *testing.T, w *sp232World, id []byte, label string) {
	t.Helper()
	open, err := w.effects.Read(id)
	require.NoError(t, err, label)
	require.NotNil(t, open, label)
	require.False(t, open.HasAcknowledged(0), label)
	require.False(t, w.fundingState(id).HasOutcome(0), "%s: a refusal consumes no outcome (AR-13-Q07)", label)
}

// sp238ERedrive redrives leg 0 and returns the same retained leg.
func sp238ERedrive(t *testing.T, w *sp232World, id []byte, original vmcommon.OutputTransfer) vmcommon.OutputTransfer {
	t.Helper()
	output := &vmcommon.VMOutput{}
	_, err := w.effects.Redrive(output, id, 0, 100+sp232LegGas)
	require.NoError(t, err)
	transfers := sp232Transfers(output)
	require.Len(t, transfers, 1)
	require.Equal(t, original.Data, transfers[0].Data, "the same retained leg")
	return transfers[0]
}

// sp238EAcknowledgeAndClose acknowledges leg 0 from its evidence; the effect
// closes.
func sp238EAcknowledgeAndClose(t *testing.T, w *sp232World, s *sp232Shard, id []byte) {
	t.Helper()
	s.settle()
	progress, err := w.acknowledge(s, id, 0)
	require.NoError(t, err)
	require.Equal(t, AdminEffectProgress{Applied: true, Closed: true, Remaining: 5}, progress)
}

func (s *sp232Shard) sp238ESetItem(key, value []byte) {
	s.t.Helper()
	account, err := s.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(s.t, err)
	require.NoError(s.t, account.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(key, value))
	require.NoError(s.t, s.store.SaveAccount(account))
	s.commit()
}

// TRANSIENT: the token is not yet a member of the shard's registry (a late
// prepared dependency); the leg applies once the member does.
func TestQualSP238ARejectedLegWithALateRegistryMemberAppliesOnceTheMemberDoes(t *testing.T) {
	w := sp232New(t)
	const late = "LATER-0a1b2c"
	s := w.shards[1]
	id, transfers := w.open(sp238EGrantOf(w, 1, late, s.holder, core.ESDTRoleLocalMint))
	s.refused("not a member of this shard's registry", sp238ELegInput(t, s, transfers[0]))
	sp238EPending(t, w, id, "rejected")
	s.refused("redriven, still not a member", sp238ELegInput(t, s, sp238ERedrive(t, w, id, transfers[0])))

	_, err := s.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{[]byte(late), {0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8)}},
		RecipientAddr: registryDeltaSystemAddress(1), Function: RegistryDeltaFunctionName})
	require.NoError(t, err)
	s.commit()
	output, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err, "eligible again: the member arrived")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp232Roles(core.ESDTRoleLocalMint), s.value(s.holder, append([]byte(adminRolesKeyPrefix), late...)))
	sp238EAcknowledgeAndClose(t, w, s, id)
}

// TRANSIENT: the token's type is not materialized on the shard (another
// family's type in its global item); the leg applies once it is.
func TestQualSP238ARejectedLegWithTheTypeNotMaterializedAppliesOnceItIs(t *testing.T) {
	w := sp232New(t)
	s := w.shards[0]
	item := append([]byte(adminTokenKeyPrefix), sp232Token...)
	s.sp238ESetItem(item, []byte{0, 3})
	id, transfers := w.open(w.grant(0, core.ESDTRoleLocalMint))
	s.refused("the type of another family", sp238ELegInput(t, s, transfers[0]))
	sp238EPending(t, w, id, "rejected")
	s.refused("redriven, still another family", sp238ELegInput(t, s, sp238ERedrive(t, w, id, transfers[0])))

	s.sp238ESetItem(item, []byte{0, 1})
	output, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err, "eligible again: the fungible type materialized")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp232Roles(core.ESDTRoleLocalMint), s.roles())
	sp238EAcknowledgeAndClose(t, w, s, id)
}

// TRANSIENT: the local binding is not held (a late prepared dependency); the
// leg applies once the shard holds it.
func TestQualSP238ARejectedLegWithoutItsBindingAppliesOnceTheBindingIsHeld(t *testing.T) {
	w := sp232New(t)
	s := w.shards[2]
	context := sp232Context("CURRENT_CEB", 2, nil, nil, nil)
	delete(s.binding.held, context)
	id, transfers := w.open(w.grant(2, core.ESDTRoleLocalMint))
	s.refused("the binding not held", sp238ELegInput(t, s, transfers[0]))
	sp238EPending(t, w, id, "rejected")
	s.refused("redriven, still not held", sp238ELegInput(t, s, sp238ERedrive(t, w, id, transfers[0])))

	s.binding.held[context] = struct{}{}
	output, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err, "eligible again: the binding is held")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	sp238EAcknowledgeAndClose(t, w, s, id)
}

// TRANSIENT (insufficient reserved work, L3316): a carrier that brings less
// than the retained destination work is refused; the redrive brings it in
// full and applies.
func TestQualSP238ALegWithLessThanItsDestinationWorkAppliesOnItsRedrive(t *testing.T) {
	w := sp232New(t)
	s := w.shards[0]
	id, transfers := w.open(w.grant(0, core.ESDTRoleLocalMint))
	short := transfers[0]
	short.GasLimit = sp232Price().Destination - 1
	s.refused("less than the destination work", sp238ELegInput(t, s, short))
	sp238EPending(t, w, id, "rejected")
	output, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	sp238EAcknowledgeAndClose(t, w, s, id)
}

// CONDITIONAL (the A->B->A admin state of an UNAPPLIED leg, L3316): another
// change came first, so the target is not the predecessor; the leg is
// refused while it is not, and applies when the target is exactly the
// predecessor again.
func TestQualSP238ARejectedLegAppliesOnlyWhenItsTargetIsExactlyThePredecessorAgain(t *testing.T) {
	w := sp232New(t)
	s := w.shards[0]
	id, transfers := w.open(w.grant(0, core.ESDTRoleLocalMint))
	s.native(core.BuiltInFunctionSetESDTRole, s.holder, []byte(sp232Token), []byte(core.ESDTRoleLocalBurn))
	s.commit()
	require.Equal(t, sp232Roles(core.ESDTRoleLocalBurn), s.roles(), "B: another role first")
	s.refused("the target is not the predecessor", sp238ELegInput(t, s, transfers[0]))
	sp238EPending(t, w, id, "rejected")
	s.refused("redriven, still not the predecessor", sp238ELegInput(t, s, sp238ERedrive(t, w, id, transfers[0])))

	s.native(core.BuiltInFunctionUnSetESDTRole, s.holder, []byte(sp232Token), []byte(core.ESDTRoleLocalBurn))
	s.commit()
	require.Empty(t, s.roles(), "A again: the native unset leaves no roles item")
	require.Equal(t, w.rolesHash(s.holder), w.stateHash(s.holder, append([]byte(adminRolesKeyPrefix), sp232Token...), s.roles(),
		append([]byte(adminNonceKeyPrefix), sp232Token...), nil), "exactly the predecessor's state")
	output, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err, "eligible again: exactly the predecessor")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp232Roles(core.ESDTRoleLocalMint), s.roles())
	sp238EAcknowledgeAndClose(t, w, s, id)
}

// PERMANENT: the target is not the effect's locus on the shard (a contract
// address); no state of the shard makes the unchanged leg eligible, and every
// redrive is refused alike.
func TestQualSP238ALegWhoseTargetIsNotItsLocusIsRefusedOnEveryRedrive(t *testing.T) {
	w := sp232New(t)
	s := w.shards[1]
	contract := make([]byte, 32)
	contract[12], contract[31] = 5, 1
	require.True(t, core.IsSmartContractAddress(contract))
	id, transfers := w.open(sp238EGrantOf(w, 1, sp232Token, contract, core.ESDTRoleLocalMint))
	s.refused("a contract target", sp238ELegInput(t, s, transfers[0]))
	for range 3 {
		s.refused("redriven: the same refusal", sp238ELegInput(t, s, sp238ERedrive(t, w, id, transfers[0])))
	}
	sp238EPending(t, w, id, "never eligible: pending")
	require.Equal(t, uint64(3), w.fundingState(id).Redrives, "each redrive paid by its caller")
}

// Duplicate and reordered rejection and success (L3316; AR-13-Q02, Q05): a
// leg refused, then applied on its redrive; the refused copy delivered again
// is now the same answer with no second mutation; once the target moved on,
// a late copy is refused - and that refusal cannot regress the applied item:
// the Acknowledge still closes the effect from its evidence.
func TestQualSP238ARejectionThenSuccessThenLateCopiesYieldOneMutationAndOneTerminalization(t *testing.T) {
	w := sp232New(t)
	s := w.shards[0]
	item := append([]byte(adminTokenKeyPrefix), sp232Token...)
	s.sp238ESetItem(item, []byte{0, 3})
	id, transfers := w.open(w.grant(0, core.ESDTRoleLocalMint))
	s.refused("rejected first", sp238ELegInput(t, s, transfers[0]))
	s.sp238ESetItem(item, []byte{0, 1})
	first, err := s.deliver(sp238ERedrive(t, w, id, transfers[0]))
	require.NoError(t, err)
	applied := s.commit()

	again, err := s.deliver(transfers[0])
	require.NoError(t, err, "the refused copy, delivered again after the success")
	require.Equal(t, first.ReturnData, again.ReturnData, "the same answer")
	require.Equal(t, applied, s.commit(), "no second mutation")

	s.native(core.BuiltInFunctionUnSetESDTRole, s.holder, []byte(sp232Token), []byte(core.ESDTRoleLocalMint))
	s.commit()
	s.refused("a late copy once the target moved on", sp238ELegInput(t, s, transfers[0]))
	sp238EAcknowledgeAndClose(t, w, s, id)
	open, err := w.effects.Read(id)
	require.NoError(t, err)
	require.Nil(t, open, "one terminalization")
}

// AR-13-Q01 and Q06, distinguished: at the metachain a leg never delivered and
// a rejected leg look alike - pending, no bit, no outcome ("silence is not
// proof of rejection") - and both become eligible by the same redrive; a leg
// applied whose answer was lost differs by the applied item on its shard: the
// Acknowledge closes it from that evidence without a redrive, and a redrive
// gives the same answer with no second mutation.
func TestQualSP238DeliveryUnknownRejectionAndLostAcknowledgementAreDistinguished(t *testing.T) {
	w := sp232New(t)
	id, transfers := w.open(w.limited())
	unknown, rejected, lost := w.shards[0], w.shards[1], w.shards[2]

	// Shard 1 rejects (the binding not held); shard 0's leg never arrives;
	// shard 2 applies and its answer is lost.
	context := sp232Context("CURRENT_CEB", 2, nil, nil, nil)
	delete(rejected.binding.held, context)
	rejected.refused("rejected", sp238ELegInput(t, rejected, transfers[1]))
	_, err := lost.deliver(transfers[2])
	require.NoError(t, err)
	lost.settle()
	open, err := w.effects.Read(id)
	require.NoError(t, err)
	require.Equal(t, []byte{0}, open.Acknowledged, "unknown and rejected alike: no bit")
	require.Nil(t, unknown.value(core.SystemAccountAddress, w.appliedKey(id, 0)))
	require.Nil(t, rejected.value(core.SystemAccountAddress, w.appliedKey(id, 1)))
	require.NotNil(t, lost.value(core.SystemAccountAddress, w.appliedKey(id, 2)), "the lost answer's leg is applied on its shard")

	// The lost acknowledgement: closed from evidence, no redrive.
	progress, err := w.acknowledge(lost, id, 2)
	require.NoError(t, err)
	require.True(t, progress.Applied)
	// The unknown and the rejected leg: the same redrive.
	rejected.binding.held[context] = struct{}{}
	for leg, s := range map[uint32]*sp232Shard{0: unknown, 1: rejected} {
		output := &vmcommon.VMOutput{}
		_, err = w.effects.Redrive(output, id, leg, 100+sp232LegGas)
		require.NoError(t, err)
		_, err = s.deliver(sp232Transfers(output)[0])
		require.NoError(t, err, "leg %d applies on its redrive", leg)
		s.settle()
		_, err = w.acknowledge(s, id, leg)
		require.NoError(t, err)
	}
	open, err = w.effects.Read(id)
	require.NoError(t, err)
	require.Nil(t, open, "closed")
}
