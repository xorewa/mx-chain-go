package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY, component scope. F09 26E (SP2-54, entry-282 package 54.1):
// the existing emergency history owner over a labelled synthetic F1/SP2-27
// fixture. It proves no native installation, authentic source (26S stays
// open), funding, price or OPEN. Architecture L2501-2503 and L6337-6340.
//
// The genuine initial history is accepted only once the explicit first head
// is canonical, retained, dispatched and terminally applied on every shard.
// A missing head, a pending head, an undispatched first head and a partial
// replication are each refused with the existing exact error, and no read
// changes the native root or journal.
func TestQualClaudeF0926EInitialHistoryCompleteness(t *testing.T) {
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	for _, complete := range []bool{false, true} {
		name := "partial replication"
		if complete {
			name = "complete replication"
		}
		t.Run(name, func(t *testing.T) {
			all := qualSP227Rosters(t)
			w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
			history := &emergencyReplication{owner: w.o, funding: w.funding}
			require.NoError(t, history.bindHistory())
			epoch, hash := w.p.context.CEBEpoch, bytes.Clone(w.p.context.CEBHash)

			unchanged := func(run func()) {
				t.Helper()
				root, journal := w.n.root(), w.n.store.JournalLen()
				run()
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
			}
			read := func() (*SetupOriginEffectInventory, error) {
				return history.ReadPreOpenEffectInventory(token, epoch, hash)
			}
			refused := func(want error) {
				t.Helper()
				unchanged(func() {
					inventory, err := read()
					require.ErrorIs(t, err, want)
					require.Nil(t, inventory)
				})
			}

			// Missing state is unknown, never an inactive or empty history.
			refused(ErrEmergencyHead)

			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			require.NoError(t, w.stage(w.proposal(subject, EmergencyInitialize, 0)))
			refused(ErrEmergencyHead) // pending first head
			w.finalize(block)
			current, err := w.o.CurrentHead(subject)
			require.NoError(t, err)
			require.Equal(t, uint64(1), current.Version)
			require.False(t, current.Active)
			refused(ErrEmergencyHead) // canonical but not retained/dispatched

			replicas := make([]*f1EmergencyNode, 3)
			for i := range replicas {
				replicas[i] = f1EmergencyNew(t, uint32(i), nil, all)
			}
			if !complete {
				// Two of three terminal applications: an incomplete floor.
				f1EmergencyReplicateCurrent(t, w, replicas[:2], history, subject)
				refused(errSetupControlCompletion)
				_, entry, err := history.history(subject, 1)
				require.NoError(t, err)
				width := w.o.codec.hasher.Size()
				require.NotEqual(t, make([]byte, width), entry.proofs[:width])
				require.NotEqual(t, make([]byte, width), entry.proofs[width:2*width])
				require.Equal(t, make([]byte, width), entry.proofs[2*width:])
				return
			}
			f1EmergencyReplicateCurrent(t, w, replicas, history, subject)

			var inventory *SetupOriginEffectInventory
			unchanged(func() {
				inventory, err = read()
				require.NoError(t, err)
			})
			require.True(t, validSetupOriginInventory(inventory, token, epoch, hash, 3))
			_, entry, err := history.history(subject, 1)
			require.NoError(t, err)
			leg, err := history.candidateLeg(&entry.candidate)
			require.NoError(t, err)
			require.Len(t, inventory.Effects, 1)
			effect := inventory.Effects[0]
			require.Equal(t, leg.effect, effect.Identity)
			require.Equal(t, []uint32{0, 1, 2}, effect.Targets)
			width := w.o.codec.hasher.Size()
			for shard, proof := range effect.TerminalProofs {
				require.Equal(t, entry.proofs[shard*width:(shard+1)*width], proof)
				require.NotEqual(t, make([]byte, width), proof)
			}
			require.Equal(t, EmergencyInitialize, entry.candidate.operation)
			require.Zero(t, entry.candidate.previousVersion)
			require.Empty(t, entry.candidate.previousID)
			final, _, err := w.o.heads.final(mustEmergencyKey(t, w.o, subject))
			require.NoError(t, err)
			require.Equal(t, final, entry.raw)
			// Same reads, same answer; a different binding is refused.
			sameInventory := func() {
				t.Helper()
				unchanged(func() {
					again, e := read()
					require.NoError(t, e)
					require.Equal(t, inventory, again)
				})
			}
			refusedBinding := func(requestEpoch uint64, requestHash []byte) {
				t.Helper()
				unchanged(func() {
					result, e := history.ReadPreOpenEffectInventory(token, requestEpoch, requestHash)
					require.ErrorIs(t, e, ErrEmergencyHead)
					require.Nil(t, result)
				})
			}
			unchanged(func() {
				sameInventory()
				refusedBinding(epoch+1, hash)
				other := bytes.Repeat([]byte{9}, len(hash))
				refusedBinding(epoch, other)
				// History retained under another CEB is not the history of
				// the current CEB, even when the read names the current one.
				w.p.context.CEBHash = other
				refusedBinding(epoch, other)
				// Nor is a history that names the retained CEB current once
				// the locally applied CEB has moved on.
				refused(ErrEmergencyHead)
				w.p.context.CEBHash = bytes.Clone(hash)
				sameInventory()
			})

			// A pending successor makes the current history unknown again;
			// the retained initial record is not reported as complete.
			block = w.n.next(false)
			require.NoError(t, w.n.begin(block))
			require.NoError(t, w.stage(w.proposal(subject, EmergencyAdd, 1)))
			refused(ErrEmergencyHead)
		})
	}
}

func mustEmergencyKey(t *testing.T, o *EmergencyHeadOwner, s EmergencyHeadSubject) []byte {
	t.Helper()
	key, err := o.key(s)
	require.NoError(t, err)
	return key
}

// The setup owner accepts only the history it bound from the registered
// emergency class as the pre-OPEN emergency inventory owner. Without that
// class nothing is bound and no other reader is accepted in its place.
func TestQualClaudeF0926ESetupEmergencyInventoryOwner(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	native := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, native.bindHistory())
	token, hash := []byte("RWA-abcdef"), w.p.context.CEBHash
	detached := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}
	admin := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}
	value := &f1Q8bEffectReader{inventory: f1Q8bOriginFixture(token, hash)}

	unchanged := func(run func()) {
		t.Helper()
		root, journal := w.n.root(), w.n.store.JournalLen()
		run()
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
	}

	// Classified setup with the registered class bound.
	bound := &SetupOperations{preOpenInventoryRequired: true, nativeOpenOwnersRequired: true, nativeEmergencyHistory: native}
	unchanged(func() {
		require.ErrorIs(t, bound.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Value: value, Emergency: detached}), errSetupControlCompletion)
		require.Nil(t, bound.preOpenOwners)
		require.Same(t, native, bound.nativeEmergencyHistory)
	})
	other := &emergencyReplication{owner: w.o, funding: w.funding}
	unchanged(func() {
		require.ErrorIs(t, bound.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Value: value, Emergency: other}), errSetupControlCompletion)
		require.Nil(t, bound.preOpenOwners)
		require.Same(t, native, bound.nativeEmergencyHistory)
	})
	unchanged(func() {
		require.NoError(t, bound.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Value: value, Emergency: native}))
		require.Same(t, native, bound.preOpenOwners.Emergency)
	})

	// Classified setup without a registered class: no history is bound.
	unbound := &SetupOperations{preOpenInventoryRequired: true, nativeOpenOwnersRequired: true}
	for _, emergency := range []SetupPreOpenEffectInventoryReader{detached, native} {
		unchanged(func() {
			require.ErrorIs(t, unbound.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{Administrative: admin, Value: value, Emergency: emergency}), errSetupControlCompletion)
			require.Nil(t, unbound.preOpenOwners)
			require.Nil(t, unbound.nativeEmergencyHistory)
		})
	}
	unchanged(func() {
		require.ErrorIs(t, unbound.BindNativePreOpenValueInventory(value), errSetupControlCompletion)
		require.Nil(t, unbound.preOpenOwners)
		require.Nil(t, unbound.nativeEmergencyHistory)
	})
}
