package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// sp223PlainHost is a host with the convergence interface and nothing more:
// the node's canonical host behind the interface alone, so that the records
// cannot ask it for the read-only budget services.
type sp223PlainHost struct{ convergenceHost }

// sp223WritesOnlyHost adds to the plain host the list of admission writes and
// not the charge of a list: a host with one of the two read-only services.
type sp223WritesOnlyHost struct {
	convergenceHost
	inner *ConvergenceHost
}

func (h sp223WritesOnlyHost) admissionWrites(binding []byte, retainedBytes uint64) ([]scopedAdmissionWrite, error) {
	return h.inner.admissionWrites(binding, retainedBytes)
}

// The read-only creation check (creationWrites, admitsCreate), the cases the
// sweep of the limits does not make:
//
//   - a transition that does not encode (no shards) is refused by both forms,
//     with nothing written;
//   - a phase that exists and is COMPLETE: the read-only form verifies the
//     parent receipt as the creation's repeat does - consistent, it retains
//     nothing and is no error; with the parent receipt gone, it is refused;
//   - a host WITHOUT the read-only budget services ("a host without the
//     service is asked nothing about the budget"): the read-only form has
//     nothing to charge and admits; the creation itself is then decided by
//     the host's Admission, here under a budget with no room: the read-only
//     form admitted what the creation refuses - the documented limit of a
//     host without the service, pinned.
func TestQualSP223ReadOnlyCreationRemainingCases(t *testing.T) {
	w := sp223New(t, sp223Ample())
	// Does not encode.
	none := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 30, false)
	none.shards = nil
	journal := w.store.JournalLen()
	verdict := w.records.admitsCreate(none)
	require.Error(t, verdict)
	require.Equal(t, verdict, w.records.create(none))
	require.Equal(t, journal, w.store.JournalLen())

	// COMPLETE.
	tr := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 40, true)
	require.NoError(t, w.records.create(tr))
	for _, a := range sp223Acks(t, 50, w.binding(tr)) {
		require.NoError(t, w.deliver(tr, a))
	}
	require.NoError(t, w.records.complete(tr))
	key, binding, err := w.records.encode(tr)
	require.NoError(t, err)
	progress, err := w.records.load(key, binding, len(tr.shards))
	require.NoError(t, err)
	require.Equal(t, "COMPLETE", progress.status)
	journal = w.store.JournalLen()
	own, err := w.records.creationWrites(tr)
	require.NoError(t, err, "a complete, consistent phase")
	require.Empty(t, own, "retains nothing more")
	require.NoError(t, w.records.admitsCreate(tr))
	require.Equal(t, journal, w.store.JournalLen())
	parentKey, _, err := w.host.parent(binding, make([]byte, w.hasher.Size()))
	require.NoError(t, err)
	require.NotEmpty(t, w.value(string(parentKey)), "the parent receipt of the completed phase")
	// The host's read-only completion write of the same binding: the receipt
	// exists, so a second completion is refused before any write.
	_, err = w.host.completionWrite(binding)
	require.ErrorIs(t, err, errConvergence, "a receipt that exists")
	_, err = w.host.completionWrite([]byte("no binding"))
	require.Error(t, err, "a binding that does not decode")
	qualRecordPut(t, w.store, parentKey, nil)
	require.Error(t, w.records.admitsCreate(tr), "COMPLETE without its parent receipt")
	// No block in execution: the host's charge of a list is refused with the
	// block source's error, as Admission is.
	fresh := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 70, true)
	w.block.hash = nil
	require.ErrorIs(t, w.records.admitsCreate(fresh), ErrFinalityImport)
	require.ErrorIs(t, w.records.create(fresh), ErrFinalityImport)

	// A host without the read-only services, under a budget with no room.
	tight := sp223New(t, RegistrationResourceLimits{Records: 1, RetainedBytes: 1 << 40, NewRecordsPerEpoch: 1 << 20})
	candidate := tight.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 60, true)
	require.ErrorIs(t, tight.records.admitsCreate(candidate), errScopedAdmission, "the canonical host: no room")
	boundary, err := NewRollbackContainment(tight.store)
	require.NoError(t, err)
	plain, err := newConvergenceRecords(tight.store, boundary, &marshal.GogoProtoMarshalizer{}, tight.hasher, 4096, 16, sp223PlainHost{tight.host})
	require.NoError(t, err)
	journal = tight.store.JournalLen()
	own, err = plain.creationWrites(candidate)
	require.NoError(t, err)
	require.Empty(t, own, "nothing to charge: the host has no such service")
	require.NoError(t, plain.admitsCreate(candidate), "asked nothing about the budget")
	require.Equal(t, journal, tight.store.JournalLen())
	require.ErrorIs(t, plain.create(candidate), errScopedAdmission, "the creation itself is still decided by the host's Admission")
	// A host that lists its admission writes and has no charge of a list: the
	// writes are listed and nothing charges them.
	listing, err := newConvergenceRecords(tight.store, boundary, &marshal.GogoProtoMarshalizer{}, tight.hasher, 4096, 16, sp223WritesOnlyHost{tight.host, tight.host})
	require.NoError(t, err)
	own, err = listing.creationWrites(candidate)
	require.NoError(t, err)
	require.NotEmpty(t, own)
	require.NoError(t, listing.admitsCreate(candidate))
	require.Equal(t, journal, tight.store.JournalLen())
}
