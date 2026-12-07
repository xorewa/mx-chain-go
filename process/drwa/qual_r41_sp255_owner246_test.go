package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Reconstruct the same native class owners on reopened accounts. All
// phase/authority facts still come from their explicitly test-only suppliers.
func qualR41ReopenRecovery(t *testing.T, f *qualRecoveryFixture) {
	t.Helper()
	w := f.w
	_, _, err := f.g.boundary.Commit()
	require.NoError(t, err)
	w.store = qualSP224Reopen(t, w.store)
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(t, err)
	source := qualClockSource(w.clock, w.store)
	c, err := newRegistrationRecords(w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	host, err := newSetupCurrentHost(c, source, f.node.coord)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 64, host)
	require.NoError(t, err)
	reader, err := newCurrentLifecycleReader(current, w.boundary, source, f.node.coord)
	require.NoError(t, err)
	previous := w.g
	w.g, err = newProtectedGovernedActionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
		previous.domain, w.total, w.ordinary, w.protected, w.owner, source, previous.subjects,
		protectedAdmissionPolicy{classes: [][]byte{qualRecoveryClasses.pa, qualRecoveryClasses.pr, qualRecoveryClasses.both}, scopes: w, reader: w, limits: w.limits(), retainedBytes: w.share})
	require.NoError(t, err)
	r, err := newRequalificationRecords(reader, f.host, w.g, f.owner.class, &qualRequalificationPhases{f.ph, w.store})
	require.NoError(t, err)
	f.p, err = newProgrammeRecoveryRecords(r, f.rh, qualRecoveryClasses, qualRecoveryPurposes)
	require.NoError(t, err)
	f.owner, f.g = r, w.g
}

func TestQualR41SP255Owner246RefusalPersists(t *testing.T) {
	for _, row := range []struct {
		name        string
		root, child []string
		class       []byte
	}{
		{"PA-in-PR", []string{scopedPR}, []string{scopedPA}, qualRecoveryClasses.pa},
		{"PR-in-PA", []string{scopedPA}, []string{scopedPR}, qualRecoveryClasses.pr},
		{"joint", []string{scopedPA}, []string{scopedPA, scopedPR}, qualRecoveryClasses.both},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := newQualRecovery(t, "WIND_DOWN_SEALED", row.root...)
			f.startRecovery()
			w := f.w
			old, _, _, err := w.g.load(f.action)
			require.NoError(t, err)
			body, err := decodeProgrammeRecoveryPayload(w.g.codec, f.payload)
			require.NoError(t, err)
			roles := make([][]byte, len(row.child))
			for i, role := range row.child {
				roles[i] = []byte(role)
			}
			linked := qualRecordFrame(qualRecordFrame(roles...), body.plan, old.id)
			proposal := w.proposal(string(row.class), sp238SToken, linked)
			// No authority or effect is attempted: the class policy itself
			// rejects before certificate evaluation and all proposal writes.
			// This is an ordinary refusal test of the owner-selected class bound.
			_, _, id := w.identity(proposal)
			check := func() {
				root, err := w.store.RootHash()
				require.NoError(t, err)
				journal := w.store.JournalLen()
				held, raw, err := f.p.read(old.proposal.token)
				require.NoError(t, err)
				require.Equal(t, old.id, held.action)
				_, err = w.g.proposeAdmitted(w.ctx, proposal, []byte("test-scoped admission document"))
				require.ErrorIs(t, err, errProgrammeRecovery)
				after, err := w.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.store.JournalLen())
				_, afterHead, err := f.p.read(old.proposal.token)
				require.NoError(t, err)
				require.Equal(t, raw, afterHead)
				_, _, _, err = w.g.load(id)
				require.Error(t, err)
			}
			check()
			root, err := w.store.RootHash()
			require.NoError(t, err)
			qualR41ReopenRecovery(t, f)
			reopened, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, reopened)
			check()
		})
	}
}
