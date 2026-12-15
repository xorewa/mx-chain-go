package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This is the destination's installed current-CEB binding check. The test
// uses the existing shard setup owner and its replicated CEB; the native
// AdminEffectFunction still checks provenance and the actual state hashes.
func TestX55CurrentSetupRoleBindingSelectsOnlyCurrentListedRole(t *testing.T) {
	_, err := NewCurrentSetupRoleBinding(nil)
	require.ErrorIs(t, err, ErrSetupAdminState)
	var family, role []byte
	o := sp238SOpsNew(t, func(b *cebBody) {
		family = []byte(core.ESDTType(b.tokenType).String())
		role = []byte(core.ESDTRoleLocalMint)
		if string(family) != core.FungibleESDT {
			role = []byte(core.ESDTRoleNFTCreate)
		}
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(role): {b.supplyOrigin}}, string(role))
		b.expectedTokenAdminStateHash = bytes.Repeat([]byte{7}, 32) // TEST-ONLY D1 parameter.
	})
	target := o.m.ceb.body.supplyOrigin
	shard := sp238SCoordinator(t, core.MetachainShardId).ComputeId(target)
	o.m.shard(shard, 41, func(s *sp238SSetupShard) {
		owner := s.setup(false)
		binding, err := NewCurrentSetupRoleBinding(owner)
		require.NoError(t, err)
		effect := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "CURRENT_CEB", TokenID: o.i.token,
			TokenType: family, Epoch: 1, Function: core.BuiltInFunctionSetESDTRole,
			Arguments: [][]byte{o.i.token, role}, TargetShard: shard, Target: target}
		require.NoError(t, binding.VerifyAdminEffect(effect))
		wrong := effect
		wrong.Binding = "unselected"
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.Arguments = [][]byte{o.i.token, nil}
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.Arguments = [][]byte{o.i.token, []byte(core.ESDTRoleTransfer)}
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.Arguments = [][]byte{o.i.token, []byte(core.ESDTRoleNFTUpdateAttributes)}
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.Target = bytes.Repeat([]byte{9}, 32)
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.Epoch = 2
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		wrong = effect
		wrong.TokenType = []byte(core.MetaESDT)
		require.ErrorIs(t, binding.VerifyAdminEffect(wrong), ErrSetupAdminState)
		refuseWithout := func(key []byte) {
			t.Helper()
			snapshot := s.node.store.JournalLen()
			sp238Put(t, s.node.store, key, nil)
			root, journal := qualSP224State(t, s.node.store)
			require.Error(t, binding.VerifyAdminEffect(effect))
			after, afterJournal := qualSP224State(t, s.node.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.NoError(t, s.node.store.RevertToSnapshot(snapshot))
			require.NoError(t, binding.VerifyAdminEffect(effect))
		}
		identity, err := owner.codec.frame(o.i.token)
		require.NoError(t, err)
		refuseWithout(append([]byte(currentLocalPointerPrefix), identity...))
		bodyIdentity, err := owner.codec.frame(o.i.token, binary.BigEndian.AppendUint64(nil, 1))
		require.NoError(t, err)
		refuseWithout(append([]byte(currentLocalBodyPrefix), bodyIdentity...))
	})
}
