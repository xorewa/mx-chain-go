package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// TestC2JFirstOpenEmptyValueInventory checks the native source attachment
// and the installed first-OPEN reader. Source and tariff fixtures below are
// TEST ONLY; neither is admitted as an actual programme source or price.
func TestC2JFirstOpenEmptyValueInventory(t *testing.T) {
	t.Run("source attachment and omitted maintenance", func(t *testing.T) {
		w := newClaudeDirectFTSourceWorld(t)
		require.ErrorIs(t, (*NativeDirectHolderOwner)(nil).BindNativeFirstOpenValueQuiescence(), ErrSetupShard)
		require.True(t, (*nativeFirstOpenValueQuiescence)(nil).IsInterfaceNil())
		_, _, nilErr := (*nativeFirstOpenValueQuiescence)(nil).OpenEffects(w.token)
		require.ErrorIs(t, nilErr, ErrSetupShard)
		current := &claudeDirectFTCurrent{}
		owner := w.executeOwner(current, nil)
		require.NoError(t, owner.BindNativeFirstOpenValueQuiescence())
		require.Nil(t, w.setup.quiescence, "no installed source keeps the existing refusal")
		owner.args.DirectSource = &claudeDirectFTSourceOwner{} // TEST ONLY source fixture
		owner.args.ValueFunding = nil
		require.ErrorIs(t, owner.BindNativeFirstOpenValueQuiescence(), ErrSetupShard)
		require.Nil(t, w.setup.quiescence)
		owner.args.ValueFunding = &CarrierFunding{} // TEST ONLY detached owner
		require.ErrorIs(t, owner.BindNativeFirstOpenValueQuiescence(), ErrSetupShard)
		require.Nil(t, w.setup.quiescence)
		owner.args.ValueFunding = w.funding
		require.NoError(t, owner.BindNativeFirstOpenValueQuiescence())
		require.False(t, w.setup.quiescence.IsInterfaceNil())
		require.ErrorIs(t, owner.BindNativeFirstOpenValueQuiescence(), ErrSetupShard)
		count, root, err := w.setup.quiescence.OpenEffects(w.token)
		require.NoError(t, err)
		require.Zero(t, count)
		require.Equal(t, common.EmptyTrieHash, root)
		_, _, err = w.setup.quiescence.OpenEffects([]byte("OTHER-000000"))
		require.Error(t, err, "an unmatched token is not an empty target")
		owner.args.DirectSource = nil // omitted source maintenance after attachment
		_, _, err = w.setup.quiescence.OpenEffects(w.token)
		require.ErrorIs(t, err, ErrSetupShard)
		owner.args.DirectSource = &claudeDirectFTSourceOwner{}
		w.setup.args.Effects = nil // omitted accumulator maintenance
		_, _, err = w.setup.quiescence.OpenEffects(w.token)
		require.ErrorIs(t, err, ErrSetupShard)
		w.setup.args.Effects = w.effects
		owner.args.BatchSource = &qualF6UnavailableBatchSource{} // TEST ONLY batch source fixture
		_, _, err = w.setup.quiescence.OpenEffects(w.token)
		require.ErrorIs(t, err, ErrSetupShard, "partial batch installation cannot be read as empty")
		owner.args.BatchMaxLegs, owner.args.BatchMaxAmountBytes = 1, 1 // TEST ONLY bounds
		owner.args.DirectSource = nil                                  // TEST ONLY batch-only attachment
		count, root, err = w.setup.quiescence.OpenEffects(w.token)
		require.NoError(t, err)
		require.Zero(t, count)
		require.Equal(t, common.EmptyTrieHash, root)
		key, err := w.effects.key(w.token)
		require.NoError(t, err)
		account, err := w.effects.codec.state.systemAccount()
		require.NoError(t, err)
		original, _, err := account.RetrieveValue(key)
		require.NoError(t, err)
		original = bytes.Clone(original)
		qualRecordPut(t, w.store, key, nil) // missing initialized zero
		_, _, err = w.setup.quiescence.OpenEffects(w.token)
		require.Error(t, err)
		qualRecordPut(t, w.store, key, original)
	})

	t.Run("canonical current CEB and all targets", func(t *testing.T) {
		f1SetupThroughOpenWithInventoryCheckTrie(t, false, []byte("preserve-and-close"), nil, nil,
			func(o *sp238SOps, _ SetupPreOpenEffectInventoryReader, _ func(string)) {
				token, hash := o.i.token, o.m.ceb.hash
				reader := &nativePreOpenValueHistory{origin: o.m.origin, effects: o.effects}
				_, err := (&nativePreOpenValueHistory{origin: o.m.origin, effects: &OpenEffects{}}).ReadPreOpenEffectInventory(token, 1, hash)
				requireR57Deterministic(t, err, errSetupControlCompletion)
				got, err := reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.NoError(t, err)
				require.Empty(t, got.Effects)
				require.NotNil(t, got.Effects)
				// Round 57: every read of this node's state keeps its class.
				qualR57EveryPositionNodeLocal(t, o.m.meta.store, func() error {
					_, e := reader.ReadPreOpenEffectInventory(token, 1, hash)
					return e
				}, "value pre-open inventory")
				// TEST ONLY attachment graph around the real origin records:
				// the factory uses these same pointers when all three owners exist.
				priorAdmin, priorOwners := o.ops.args.NativeAdminHistory, o.ops.preOpenOwners
				o.ops.args.NativeAdminHistory = &AdminEffects{open: o.effects}
				// TEST ONLY independent administrative/emergency fixtures; the
				// value inventory itself still comes from the real native owner.
				o.ops.preOpenOwners = &SetupPreOpenEffectOwners{
					Administrative: &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)},
					Value:          reader,
					Emergency:      &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)},
				}
				reader.operations = o.ops
				defer func() {
					reader.operations = nil
					o.ops.args.NativeAdminHistory, o.ops.preOpenOwners = priorAdmin, priorOwners
				}()
				installed, err := reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.NoError(t, err)
				require.Equal(t, got, installed)
				require.NoError(t, o.ops.verifyPreOpenInventory(token, 1, hash))
				qualR57EveryPositionNodeLocal(t, o.m.meta.store, func() error { return o.ops.verifyPreOpenInventory(token, 1, hash) },
					"installed pre-open inventory")
				o.ops.effects = &OpenEffects{} // detached metachain quiescence source
				_, err = reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.ErrorIs(t, err, errSetupControlCompletion)
				require.ErrorIs(t, o.ops.verifyPreOpenInventory(token, 1, hash), errSetupControlCompletion)
				o.ops.effects = o.effects
				wrong := bytes.Clone(hash)
				wrong[0] ^= 1
				_, err = reader.ReadPreOpenEffectInventory(token, 1, wrong)
				require.Error(t, err, "a stale CEB cannot attest current history")
				_, err = reader.ReadPreOpenEffectInventory([]byte("OTHER-000000"), 1, hash)
				require.Error(t, err, "another token cannot use this history")
				key, err := o.effects.key(token)
				require.NoError(t, err)
				account, err := o.effects.codec.state.systemAccount()
				require.NoError(t, err)
				original, _, err := account.RetrieveValue(key)
				require.NoError(t, err)
				original = bytes.Clone(original)
				sp238Put(t, o.accounts, key, nil)
				_, err = reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.Error(t, err, "missing accumulator is not zero")
				sp238Put(t, o.accounts, key, original)
				bad, err := o.effects.codec.frame([]byte(openEffectsTag), token,
					binary.BigEndian.AppendUint64(nil, 1), make([]byte, o.effects.codec.hasher.Size()))
				require.NoError(t, err)
				sp238Put(t, o.accounts, key, bad)
				_, err = reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.Error(t, err, "a nonzero effect cannot be reported as empty")
				sp238Put(t, o.accounts, key, original)
				shards := o.m.origin.args.Seal.args.Shards
				o.m.origin.args.Seal.args.Shards++ // unmatched target universe
				_, err = reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.Error(t, err)
				o.m.origin.args.Seal.args.Shards = shards
				again, err := reader.ReadPreOpenEffectInventory(token, 1, hash)
				require.NoError(t, err)
				require.Equal(t, got, again)
			}, false)
	})
}
