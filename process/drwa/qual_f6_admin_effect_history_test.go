package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The SP2-32 three-shard world uses native admin origin, destination,
// account stores, and canonical-final applied-item reader. The existing
// synthetic CEB fixture supplies the setup context (not administrative
// history or a positive native OPEN claim).
func TestQualF6AdminEffectHistory(t *testing.T) {
	// Synthetic component inventory only (O264); not an authentic C9 or OPEN receipt.
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	open := sp238Open(t, w)
	require.NoError(t, w.effects.SetOpenEffects(open))
	ceb := sp238NewCEB(t, sp232Token, 1, "preserve-and-close", nil)
	ceb.install(t, sp238Gate(t, w.meta.store), -1)
	sp238Put(t, w.accounts, sp238SLifecycleKey(sp232Token), sp238SLifecycle(sp232Token, 1, "SETUP_SEALED"))
	read := func() (*SetupOriginEffectInventory, error) {
		return w.effects.ReadPreOpenEffectInventory(token, 1, ceb.hash)
	}
	refuse := func(label string) {
		w.denied(label, func() error {
			root, err := w.accounts.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := w.accounts.JournalLen()
			inventory, err := read()
			require.ErrorIs(t, err, ErrInvalidAdminEffect, label)
			require.Nil(t, inventory, label)
			after, readErr := w.accounts.RootHash()
			require.NoError(t, readErr)
			require.Equal(t, root, after, label)
			require.Equal(t, journal, w.accounts.JournalLen(), label)
			return err
		})
	}
	refuse("never initialized")
	require.NoError(t, open.Initialize(token))
	empty, err := read()
	require.NoError(t, err)
	require.True(t, validSetupOriginInventory(empty, token, 1, ceb.hash, 3))
	require.Empty(t, empty.Effects)
	require.NotNil(t, empty.Effects, "synthetic explicit empty history is distinct from unknown history")
	require.Len(t, empty.CompleteProof, len(ceb.hash))
	identity, err := w.effects.codec.frame(token, binary.BigEndian.AppendUint64(nil, 1))
	require.NoError(t, err)
	bodyKey := append([]byte(currentLocalBodyPrefix), identity...)
	snapshot := w.accounts.JournalLen()
	sp238Put(t, w.accounts, bodyKey, []byte("wrong committed current body"))
	refuse("current body does not match the sealed CEB hash")
	require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
	root, err := w.accounts.RootHash()
	require.NoError(t, err)
	journal := w.accounts.JournalLen()
	require.ErrorIs(t, w.effects.initializeHistory(token), ErrInvalidAdminEffect, "a native history head is initialized once")
	after, err := w.accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.accounts.JournalLen())
	snapshot = w.accounts.JournalLen()
	invalidHead := binary.BigEndian.AppendUint64(nil, w.effects.args.Limits.Records+1)
	sp238Put(t, w.accounts, w.effects.historyHeadKey(token), append(invalidHead, make([]byte, 32)...))
	refuse("invalid history count")
	require.NoError(t, w.accounts.RevertToSnapshot(snapshot))

	// Use the existing readiness operations before the seal. Deliver exactly
	// the output they emitted and present the canonical destination records.
	sp238Put(t, w.accounts, sp238SLifecycleKey(sp232Token), sp238SLifecycle(sp232Token, 1, "SETUP"))
	w.acknowledgeMember(0, 1, 2)
	out, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
	require.NoError(t, err)
	legs := sp232Transfers(out)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	require.Len(t, legs, 6)
	for shard := uint32(0); shard < 3; shard++ {
		w.apply(shard, legs[shard])
		w.apply(shard, legs[3+shard])
	}
	// Each acknowledgement must find its retained original entry before
	// crediting funding. A missing entry cannot become a terminal proof.
	snapshot = w.accounts.JournalLen()
	sp238Put(t, w.accounts, w.effects.historyEntryKey(ids[0]), nil)
	evidence := w.evidence(w.shards[0], ids[0], 0)
	w.denied("missing origin at acknowledgement", func() error {
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[0], sp238Index(0), evidence), 1<<20)
		return e
	})
	require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
	// An inconsistent retained proof must not be credited a second time.
	account, err := w.effects.codec.state.systemAccount()
	require.NoError(t, err)
	premature, err := w.effects.historyEntry(account, token, ids[0])
	require.NoError(t, err)
	copy(premature[5][:32], ceb.hash)
	raw, err := w.effects.codec.frame(premature...)
	require.NoError(t, err)
	snapshot = w.accounts.JournalLen()
	sp238Put(t, w.accounts, w.effects.historyEntryKey(ids[0]), raw)
	w.denied("proof slot inconsistent with unacknowledged origin", func() error {
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[0], sp238Index(0), evidence), 1<<20)
		return e
	})
	require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
	for i, id := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			evidence := w.evidence(w.shards[shard], id, shard)
			_, _, err = w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, id, sp238Index(shard), evidence), 1<<20)
			require.NoError(t, err)
			if i != len(ids)-1 || shard != 2 {
				refuse("live administrative leg")
			}
		}
	}
	require.NoError(t, w.readiness.Verify(token))
	sp238Put(t, w.accounts, sp238SLifecycleKey(sp232Token), sp238SLifecycle(sp232Token, 1, "SETUP_SEALED"))
	complete, err := read()
	require.NoError(t, err)
	require.True(t, validSetupOriginInventory(complete, token, 1, ceb.hash, 3))
	require.Len(t, complete.Effects, 2)
	require.NotEqual(t, empty.CompleteProof, complete.CompleteProof, "the completed synthetic history is not an empty inventory")
	f1ReadFaults(t, w.meta.store, func() error { _, err := read(); return err })
	for _, effect := range complete.Effects {
		require.Contains(t, ids, effect.Identity)
		require.Equal(t, []uint32{0, 1, 2}, effect.Targets)
		require.Len(t, effect.TerminalProofs, 3)
		carrier, readErr := w.funding.Read(AdminEffectCarrierClass, effect.Identity)
		require.NoError(t, readErr)
		require.NotNil(t, carrier)
		require.Equal(t, CarrierTerminal, carrier.Phase)
		require.Equal(t, uint32(3), carrier.Legs)
		for leg := uint32(0); leg < carrier.Legs; leg++ {
			require.True(t, carrier.HasOutcome(leg))
		}
	}
	// A fully closed accumulator cannot replace specific historical evidence.
	for _, id := range ids {
		account, e := w.effects.codec.state.systemAccount()
		require.NoError(t, e)
		fields, e := w.effects.historyEntry(account, token, id)
		require.NoError(t, e)
		key := w.effects.historyEntryKey(id)
		snapshot := w.accounts.JournalLen()
		sp238Put(t, w.accounts, key, nil)
		refuse("missing historical effect")
		require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
		for target := 0; target < 3; target++ {
			clone := bytes.Clone(fields[5])
			clear(clone[target*32 : (target+1)*32])
			missing, e := w.effects.codec.frame(fields[0], fields[1], fields[2], fields[3], fields[4], clone)
			require.NoError(t, e)
			snapshot = w.accounts.JournalLen()
			sp238Put(t, w.accounts, key, missing)
			refuse("missing historical target receipt")
			require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
		}
	}

	// Freshly constructed origin and accumulator over the committed store.
	w.sp232World.restart()
	restarted := sp238Open(t, w)
	require.NoError(t, w.effects.SetOpenEffects(restarted))
	got, err := read()
	require.NoError(t, err)
	require.Equal(t, complete, got)
	snapshot = w.accounts.JournalLen()
	sp238Put(t, w.accounts, w.effects.historyHeadKey(token), nil)
	refuse("missing historical census head after restart")
	require.NoError(t, w.accounts.RevertToSnapshot(snapshot))
	_, err = w.effects.ReadPreOpenEffectInventory(token, 2, ceb.hash)
	require.Error(t, err)
	_, err = w.effects.ReadPreOpenEffectInventory(token, 1, nil)
	require.Error(t, err)
	// The records are DRWA protected state, not token-account storage.
	require.True(t, bytes.HasPrefix(w.effects.historyHeadKey(token), []byte(core.ProtectedKeyPrefix)))
}

// Sweep the actual native journal calls added to admission and completion.
// The native caller owns rollback; no proof is written from a failed read
// and no history admission survives a failed save.
func TestQualF6AdminHistoryJournalFaults(t *testing.T) {
	w := sp232New(t)
	faults := &sp232Faults{AccountsAdapter: w.meta.store, peer: true}
	w.accounts = faults
	w.build()
	accumulator, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, w.effects.SetOpenEffects(accumulator))
	token := []byte(sp232Token)
	snapshot := w.meta.store.JournalLen()
	revert := func() { require.NoError(t, w.meta.store.RevertToSnapshot(snapshot)) }
	require.Positive(t, sp232Sweep(t, faults, revert, w.metaRoot, func() error { return accumulator.Initialize(token) }))
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	snapshot = w.meta.store.JournalLen()
	var id []byte
	var transfers []vmcommon.OutputTransfer
	require.Positive(t, sp232Sweep(t, faults, revert, w.metaRoot, func() error {
		out := &vmcommon.VMOutput{}
		var e error
		id, _, e = w.effects.Open(out, w.limited(), 1000)
		transfers = sp232Transfers(out)
		return e
	}))
	for shard := uint32(0); shard < 3; shard++ {
		_, err = w.shards[shard].deliver(transfers[shard])
		require.NoError(t, err)
		w.shards[shard].settle()
	}
	_, err = w.meta.store.Commit()
	require.NoError(t, err)
	for leg := uint32(0); leg < 3; leg++ {
		snapshot = w.meta.store.JournalLen()
		evidence := w.evidence(w.shards[leg], id, leg)
		require.Positive(t, sp232Sweep(t, faults, revert, w.metaRoot, func() error {
			_, e := w.effects.Acknowledge(id, leg, evidence, 35)
			return e
		}))
		_, err = w.meta.store.Commit()
		require.NoError(t, err)
	}
	count, _, err := accumulator.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
}

// Exercise the actual OPEN lease boundary with no historical census on a
// previously seeded setup store. The native reader must not infer an empty
// history from the accumulator. The value-origin owner does not yet exist;
// the real owner installation must refuse rather than substituting a list.
func TestQualF6NativeHistoryAbsentAtOpen(t *testing.T) {
	f1SetupThroughOpenWithInventoryCheck(t, true, nil, nil, nil,
		func(o *sp238SOps, emergency SetupPreOpenEffectInventoryReader, refuse func(string)) {
			w := o.m
			admin, err := NewAdminEffects(ArgsAdminEffects{
				Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher,
				Domain: o.ops.args.Registration.args.Domain, Funding: w.funding, Block: w.meta.block,
				Evidence: w.host, Limits: w.meta.limits, RecordBytes: w.origin.codec.maxBytes, Shards: 3,
			})
			require.NoError(t, err)
			// The exact already existing native history reader can be bound
			// to the setup owner only after it has its real accumulator.
			// Neither construction creates a history or grants OPEN.
			args := o.ops.args
			origin, err := NewSetupOrigin(args.Origin.args)
			require.NoError(t, err)
			args.Origin = origin
			args.NativeAdminHistory = admin
			_, err = NewSetupOperations(args)
			require.ErrorIs(t, err, ErrSetupTransition)
			require.NoError(t, admin.SetOpenEffects(o.effects))
			root, err := o.accounts.RootHash()
			require.NoError(t, err)
			journal := o.accounts.JournalLen()
			bound, err := NewSetupOperations(args)
			require.NoError(t, err)
			bound.RequirePreOpenInventory()
			require.NoError(t, bound.SetOpenEffects(o.effects))
			require.Error(t, bound.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Emergency: emergency}))
			after, err := o.accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, o.accounts.JournalLen())

			w.refused("native historical administrative census unavailable", func() error {
				_, e := admin.ReadPreOpenEffectInventory(o.i.token, 1, w.ceb.hash)
				return e
			})
			require.Error(t, o.ops.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Emergency: emergency}))
			refuse("native value origin unavailable")
		})
}
