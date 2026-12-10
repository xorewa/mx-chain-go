package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// sp228SetAs replaces a role's current (and bound) set in the world's native
// view by the same members under another version and predecessor.
func sp228SetAs(w *sp228World, role string, version, predecessorVersion uint64, predecessor []byte) scopedAuthoritySet {
	set := w.auth.s.v.current[role]
	old := set
	set.version, set.predecessorVersion, set.predecessor = version, predecessorVersion, bytes.Clone(predecessor)
	w.auth.s.v.current[role] = set
	if bound, exists := w.auth.s.v.bound[role]; exists {
		// An authorization requires the bound set to be the current one.
		bound.version, bound.predecessorVersion, bound.predecessor = version, predecessorVersion, bytes.Clone(predecessor)
		w.auth.s.v.bound[role] = bound
	}
	return old
}

// Owner decision 64 B in the protected admission: a set's version may be zero
// and "no predecessor" is the empty predecessor hash alone. The admitting
// role's first set of version 0 admits a recovery, and so does its successor
// (version 1, predecessor version 0 with the first set's hash). A certificate
// signed for the neighbouring version, for another predecessor version, or
// for no predecessor is refused.
func TestQualSP228HAdmittingSetOfVersionZeroAndItsSuccessor(t *testing.T) {
	// The first set: version 0, no predecessor.
	w := sp228WorldNew(t, 4, 2, 2)
	sp228SetAs(w, scopedPA, 0, 0, nil)
	sp228SetAs(w, scopedPR, 0, 0, nil)
	id, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err, "admitted under first sets of version 0")
	r, _, _, err := w.g.load(id)
	require.NoError(t, err)
	require.True(t, r.protected)
	w.at(105)
	require.NoError(t, w.g.authorize(w.ctx, id, w.execution(id, scopedPR, scopedPA, scopedSA)), "and authorized under them")

	// The same certificates signed as if the admitting set had version 1.
	for _, neighbour := range []uint64{1} {
		other := sp228WorldNew(t, 4, 2, 2)
		sp228SetAs(other, scopedPA, neighbour, 0, nil)
		signed := other.sign(sp228Token, false, scopedIRA)
		sp228SetAs(other, scopedPA, 0, 0, nil)
		other.refused("signed for the neighbouring version", errInvalidAuthoritySignatures, func() error { return signed() })
	}

	// The successor: version 1, predecessor version 0 and the first set's hash.
	s := sp228WorldNew(t, 4, 2, 2)
	first := s.auth.s.v.current[scopedPA].hash
	sp228SetAs(s, scopedPA, 1, 0, first)
	_, err = s.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err, "admitted under the successor of a set of version 0")

	for label, signedAs := range map[string]func(*sp228World){
		"another predecessor version": func(x *sp228World) { sp228SetAs(x, scopedPA, 1, 1, first) },
		"no predecessor":              func(x *sp228World) { sp228SetAs(x, scopedPA, 1, 0, nil) },
		"another predecessor hash":    func(x *sp228World) { sp228SetAs(x, scopedPA, 1, 0, bytes.Repeat([]byte{9}, len(first))) },
		"the neighbouring version 0":  func(x *sp228World) { sp228SetAs(x, scopedPA, 0, 0, first) },
		"the neighbouring version 2":  func(x *sp228World) { sp228SetAs(x, scopedPA, 2, 0, first) },
	} {
		x := sp228WorldNew(t, 4, 2, 2)
		signedAs(x)
		signed := x.sign(sp228Token, false, scopedIRA)
		sp228SetAs(x, scopedPA, 1, 0, first)
		x.refused(label, errInvalidAuthoritySignatures, func() error { return signed() })
	}
}

// sign builds a recovery proposal and its admission certificates under the
// world's sets as they are now, and returns the submission, to be run after
// the test has put other sets in the node's view.
func (w *sp228World) sign(token string, high bool, targets ...string) func() error {
	w.t.Helper()
	p := w.proposal(sp228Recovery, token, sp228RecoveryPayload(targets...))
	row, supported := sp228Matrix(targets, high)
	require.True(w.t, supported)
	w.claim(p, high, targets...)
	admission := w.admission(p, row.proposer, row.admission)
	return func() error {
		_, err := w.g.proposeAdmitted(w.ctx, p, admission)
		return err
	}
}
