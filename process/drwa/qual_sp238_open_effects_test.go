package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// SP2-38, owner decision 69 ("Assign the common accumulator engineering now
// and coordinate integration with every effect-owning row. No
// missing-record-means-zero convention."): the metachain's effect owners of
// this row call the per-token open-effect accumulator (Lane S's OpenEffects;
// Part A L4426-4438) in the same journal as their own writes — the
// registration creates the token's accumulator, the admin-effect origin adds
// each effect where it writes the OpenEffect record and removes it where it
// deletes it.

func sp238Open(t *testing.T, w *sp238Drivers) *OpenEffects {
	t.Helper()
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	return open
}

func TestQualSP238AdminEffectsAreCountedFromOpenToTerminal(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	open := sp238Open(t, w)
	require.ErrorIs(t, w.effects.SetOpenEffects(nil), ErrInvalidAdminEffect)
	other := sp238DriversNew(t)
	require.ErrorIs(t, w.effects.SetOpenEffects(sp238Open(t, other)), ErrInvalidAdminEffect, "the accumulator of another store")
	require.NoError(t, w.effects.SetOpenEffects(open))
	require.ErrorIs(t, w.effects.SetOpenEffects(open), ErrInvalidAdminEffect, "once")
	require.ErrorIs(t, (*AdminEffects)(nil).SetOpenEffects(open), ErrInvalidAdminEffect)
	w.acknowledgeMember(0, 1, 2)
	call := sp238Call(RegistrationReadinessFunctionName, token)

	// A token without an accumulator on this node: no effect opens, and
	// nothing of the attempt remains (no missing-means-zero).
	w.denied("readiness of a token without an accumulator", func() error { _, _, e := w.drivers.Drive(call, 1<<20); return e })
	_, _, err := open.Read(token)
	require.ErrorIs(t, err, ErrOpenEffects)

	// With the accumulator the registration created: both readiness effects
	// are in the set from the journal that opened them.
	require.NoError(t, open.Initialize(token))
	count, root, err := open.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
	output, _, err := w.drivers.Drive(call, 1<<20)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	count, opened, err := open.Read(token)
	require.NoError(t, err)
	require.EqualValues(t, 2, count)
	// Owner decision entry 77 (D): a non-empty set has no root; none is given.
	require.Nil(t, opened)

	// Each effect leaves the set in the journal of its last acknowledgement,
	// not before.
	present := func(effect int, shard uint32) {
		evidence := w.evidence(w.shards[shard], ids[effect], shard)
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), evidence), 1<<20)
		require.NoError(t, e)
	}
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, legs[shard])
		w.apply(shard, legs[3+shard])
	}
	present(0, 0)
	present(0, 1)
	count, _, err = open.Read(token)
	require.NoError(t, err)
	require.EqualValues(t, 2, count, "an effect with an unacknowledged leg is still open")
	present(0, 2)
	count, one, err := open.Read(token)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.Nil(t, one)
	// An exact repeat of an acknowledgement removes nothing twice.
	for shard := uint32(0); shard < 3; shard++ {
		present(1, shard)
	}
	count, root, err = open.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root, "the empty set again")
	require.NoError(t, w.readiness.Verify(token))
}

func TestQualSP238RegistrationCreatesTheTokensOpenEffectAccumulator(t *testing.T) {
	const shards = uint32(3)
	w := sp238New(t, shards)
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.ErrorIs(t, w.registration.SetOpenEffects(nil), ErrInvalidRegistryRegistration)
	foreign := sp238New(t, shards)
	foreignOpen, err := NewOpenEffects(ArgsOpenEffects{Accounts: foreign.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.ErrorIs(t, w.registration.SetOpenEffects(foreignOpen), ErrInvalidRegistryRegistration, "the accumulator of another store")
	require.NoError(t, w.registration.SetOpenEffects(open))
	require.ErrorIs(t, w.registration.SetOpenEffects(open), ErrInvalidRegistryRegistration, "once")
	require.ErrorIs(t, (*RegistryRegistration)(nil).SetOpenEffects(open), ErrInvalidRegistryRegistration)

	_, _, err = open.Read([]byte(sp238Token))
	require.ErrorIs(t, err, ErrOpenEffects, "no token, no accumulator")
	w.register(sp238Token, true)
	count, root, err := open.Read([]byte(sp238Token))
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
	// Another token has its own; an identifier whose accumulator already
	// exists cannot be registered (an accumulator is never reset).
	_, _, err = open.Read([]byte("OTHER-abcdef"))
	require.ErrorIs(t, err, ErrOpenEffects)
	taken := sp238New(t, shards)
	takenOpen, err := NewOpenEffects(ArgsOpenEffects{Accounts: taken.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: taken.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, taken.registration.SetOpenEffects(takenOpen))
	require.NoError(t, takenOpen.Initialize([]byte("TAKEN-abcdef")))
	_, err = taken.store.Commit()
	require.NoError(t, err)
	before := qualSP238Root(t, taken)
	err = taken.registration.RegisterToken(sp238Creator("TAKEN-abcdef", sp279Total(sp279Delta, shards), shards, true))
	require.ErrorIs(t, err, ErrOpenEffects)
	require.Equal(t, before, qualSP238Root(t, taken), "the refused registration left nothing")
	require.Zero(t, taken.store.JournalLen())
}

func qualSP238Root(t *testing.T, w *sp238Effects) []byte {
	t.Helper()
	root, err := w.store.RootHash()
	require.NoError(t, err)
	return root
}
