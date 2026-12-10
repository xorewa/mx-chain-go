package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Case 11 of the row: admission is not execution approval (A1557-1558).
// A recovery admitted into the protected part holds one slot and nothing
// more. It cannot be authorized without the execution floor; its admission
// and proposal certificates fill no execution slot; other pending work is
// untouched and still authorizable; with the floor's own certificates it
// becomes executable and stays in the same aggregate.
func TestQualSP228HAdmissionIsNotExecutionApproval(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	ordinary, err := w.ordinaryProposal(sp228Token)
	require.NoError(t, err)
	id, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	w.expect(sp228Token, [][]byte{ordinary}, [][]byte{id})
	r, _, _, err := w.g.load(id)
	require.NoError(t, err)
	require.Equal(t, "PROPOSED", r.status)
	require.True(t, r.protected)
	require.Zero(t, w.owner.authorizations)
	require.Zero(t, w.owner.effects)

	w.at(105)
	request := w.request(scopedProgrammeRecovery, scopedAuthorize, r.proposal, id, r.digest)
	admissionAgain := w.certificate(w.request(scopedProtectedAdmission, scopedDirect, r.proposal, id, r.digest), scopedPA, "admission")
	proposalAgain := w.certificate(w.request(scopedProgrammeRecovery, scopedPropose, r.proposal, id, r.digest), scopedPR, "proposal")
	pr, pa, sa := w.certificate(request, scopedPR, "recovery"), w.certificate(request, scopedPA, "recovery"), w.certificate(request, scopedSA, "recovery")
	for label, certificates := range map[string][]byte{
		"no certificates":                             nil,
		"two of the three roles":                      qualRecordFrame(pr, pa),
		"the admission certificate in the PA slot":    qualRecordFrame(pr, admissionAgain, sa),
		"the proposal certificate in the PR slot":     qualRecordFrame(proposalAgain, pa, sa),
		"the admitting role twice":                    qualRecordFrame(pr, pa, pa),
		"a fourth certificate for an ordinary target": qualRecordFrame(pr, pa, sa, w.certificate(request, scopedATA, "recovery")),
		"the third role replaced by another":          qualRecordFrame(pr, pa, w.certificate(request, scopedATA, "recovery")),
		"the roles in another order":                  qualRecordFrame(pa, pr, sa),
		"a certificate signed by two members":         qualRecordFrame(pr, pa, w.certificate(request, scopedSA, "recovery", 0, 1)),
		"a certificate signed by another role's keys": qualRecordFrame(pr, pa, w.certificate(request, scopedATA, "recovery")),
	} {
		expected := errInvalidAuthoritySignatures
		switch label {
		case "no certificates", "two of the three roles", "a fourth certificate for an ordinary target":
			expected = errGovernedActionRecord
		}
		w.refused(label, expected, func() error { return w.g.authorize(w.ctx, id, certificates) })
	}
	require.Zero(t, w.owner.authorizations, "the class owner is not asked before the floor is met")

	// The pending ordinary action was not made stale and is authorizable.
	o, _, _, err := w.g.load(ordinary)
	require.NoError(t, err)
	require.Equal(t, "PROPOSED", o.status)
	require.NoError(t, w.g.authorize(w.ctx, ordinary, []byte("ordinary class certificates")))

	require.NoError(t, w.g.authorize(w.ctx, id, w.execution(id, scopedPR, scopedPA, scopedSA)))
	r, _, _, err = w.g.load(id)
	require.NoError(t, err)
	require.Equal(t, "EXECUTABLE", r.status)
	require.Zero(t, w.owner.effects, "authorization is not the effect")
	w.expect(sp228Token, [][]byte{ordinary}, [][]byte{id})
}

// Case 1: full ordinary occupancy with hostile refill (A1544-1545, A1564).
// An attacker keeps the ordinary part full and, in every block in which its
// entries expire, refills it before anyone else acts. The protected part is
// not reachable by ordinary work, so a certified recovery is admitted in every
// round; the total is never exceeded. Case 9 (the total bound) is asserted at
// every read of the aggregate.
func TestQualSP228HFullOrdinaryOccupancyWithHostileRefill(t *testing.T) {
	w := sp228WorldNew(t, 5, 3, 2)
	var ordinary, protected [][]byte
	refill := func() {
		for len(ordinary) < 3 {
			id, err := w.ordinaryProposal(sp228Token)
			require.NoError(t, err)
			ordinary = append(ordinary, id)
		}
		w.refused("a fourth ordinary proposal", errGovernedActionRecord, func() error { _, err := w.ordinaryProposal(sp228Token); return err })
	}
	refill()
	for round := 0; round < 4; round++ {
		w.expect(sp228Token, ordinary, protected)
		for _, target := range []string{scopedIRA, scopedCDA} {
			id, err := w.recover(sp228Token, false, target)
			require.NoError(t, err, "round %d: recovery of %s with the ordinary part full", round, target)
			protected = append(protected, id)
			w.refused("an ordinary proposal cannot take a protected slot", errGovernedActionRecord, func() error { _, e := w.ordinaryProposal(sp228Token); return e })
		}
		w.expect(sp228Token, ordinary, protected)
		w.refused("a third protected proposal", errGovernedActionRecord, func() error { _, err := w.recover(sp228Token, false, scopedFCA); return err })

		// The block in which everything proposed above expires. The attacker
		// is first: it removes its expired entries and refills at once.
		w.at(w.now + 20)
		for _, id := range ordinary {
			require.NoError(t, w.expire(id))
		}
		ordinary = nil
		refill()
		for _, id := range protected {
			require.NoError(t, w.expire(id))
		}
		protected = nil
	}
	w.expect(sp228Token, ordinary, nil)
}

// Case 2: compromised protected proposers (A1564). The proposer role alone,
// or with anything short of the independent admission of the adopted role
// over this exact action, admits nothing: no slot, no counter step, no state.
func TestQualSP228HCompromisedProposerCannotOccupyProtectedCapacity(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(scopedIRA))
	_, digest, id := w.identity(p)
	w.claim(p, false, scopedIRA)
	propose := w.request(scopedProgrammeRecovery, scopedPropose, p, id, digest)
	admit := w.request(scopedProtectedAdmission, scopedDirect, p, id, digest)
	proposal := w.certificate(propose, scopedPR, "proposal")
	good := w.certificate(admit, scopedPA, "admission")

	other := w.proposal(sp228Recovery, sp228Other, sp228RecoveryPayload(scopedIRA))
	_, otherDigest, otherID := w.identity(other)
	w.certFrom, w.certUntil = 80, 99
	expired := w.certificate(admit, scopedPA, "admission")
	w.certFrom, w.certUntil = 101, 110
	early := w.certificate(admit, scopedPA, "admission")
	w.certFrom, w.certUntil = 100, 121
	long := w.certificate(admit, scopedPA, "admission")
	w.certFrom, w.certUntil = 0, 0

	for label, evidence := range map[string][]byte{
		"no evidence":                                    nil,
		"evidence that is no frame":                      {0xff, 0xff, 0xff},
		"only the proposal":                              qualRecordFrame(proposal),
		"three certificates":                             qualRecordFrame(proposal, good, good),
		"the proposal certificate as admission":          qualRecordFrame(proposal, proposal),
		"the proposer admitting itself":                  qualRecordFrame(proposal, w.certificate(admit, scopedPR, "admission")),
		"the target admitting":                           qualRecordFrame(proposal, w.certificate(admit, scopedIRA, "admission")),
		"another role admitting":                         qualRecordFrame(proposal, w.certificate(admit, scopedSA, "admission")),
		"an execution certificate as admission":          qualRecordFrame(proposal, w.certificate(w.request(scopedProgrammeRecovery, scopedAuthorize, p, id, digest), scopedPA, "recovery")),
		"an admission of the same body on another token": qualRecordFrame(proposal, w.certificate(w.request(scopedProtectedAdmission, scopedDirect, other, otherID, otherDigest), scopedPA, "admission")),
		"an admission signed by two members":             qualRecordFrame(proposal, w.certificate(admit, scopedPA, "admission", 0, 1)),
		"an admission signed twice by one member":        qualRecordFrame(proposal, w.certificate(admit, scopedPA, "admission", 0, 0, 1)),
		"an expired admission":                           qualRecordFrame(proposal, expired),
		"an admission not yet valid":                     qualRecordFrame(proposal, early),
		"an admission valid for longer than allowed":     qualRecordFrame(proposal, long),
		"a proposal by the admitting role":               qualRecordFrame(w.certificate(propose, scopedPA, "proposal"), good),
		"a proposal by another role":                     qualRecordFrame(w.certificate(propose, scopedSA, "proposal"), good),
		"an admission certificate without signatures":    qualRecordFrame(proposal, qualRecordFrame(qualA38Split(good)[:5]...)),
	} {
		expected := errInvalidAuthoritySignatures
		switch label {
		case "no evidence", "evidence that is no frame", "only the proposal", "three certificates", "an admission certificate without signatures":
			expected = errGovernedActionRecord
		}
		w.refused(label, expected, func() error { _, err := w.submit(p, evidence); return err })
	}
	valid := qualRecordFrame(proposal, good)

	// The native view decides the loss, not the request.
	delete(w.lost, string(id))
	w.refused("no loss in the native view", errGovernedActionRecord, func() error { _, err := w.submit(p, valid); return err })
	w.lost[string(id)] = []string{scopedCDA}
	w.refused("another role lost in the native view", errGovernedActionRecord, func() error { _, err := w.submit(p, valid); return err })
	w.lost[string(id)] = []string{scopedCDA, scopedIRA}
	w.refused("more roles lost than the body names", errGovernedActionRecord, func() error { _, err := w.submit(p, valid); return err })
	w.lost[string(id)] = []string{scopedIRA}
	w.readerErr = errInvalidAuthoritySignatures
	w.refused("the native view cannot be read", errInvalidAuthoritySignatures, func() error { _, err := w.submit(p, valid); return err })
	w.readerErr = nil
	w.foreignView = true
	w.refused("the view of another programme", errInvalidAuthoritySignatures, func() error { _, err := w.submit(p, valid); return err })
	w.foreignView = false

	// The class owner's word alone does not protect, and cannot unprotect.
	no, yes := false, true
	w.owner.sayProtected = &no
	w.refused("the class owner holds the class to be ordinary", errGovernedActionRecord, func() error { _, err := w.submit(p, valid); return err })
	w.owner.sayProtected = &yes
	w.refused("the class owner calls an ordinary class protected", errGovernedActionRecord, func() error { _, err := w.ordinaryProposal(sp228Token); return err })
	w.owner.sayProtected = nil
	w.owner.proposalErr = errGovernedActionRecord
	w.refused("the class owner refuses", errGovernedActionRecord, func() error { _, err := w.submit(p, valid); return err })
	w.owner.proposalErr = nil
	w.refused("ordinary work carrying admission evidence", errGovernedActionRecord, func() error {
		_, err := w.submit(w.proposal(sp228Ordinary, sp228Token, []byte("synthetic-complete-class-body")), valid)
		return err
	})
	for label, payload := range map[string][]byte{
		"a body that is no frame":         []byte("synthetic successor body"),
		"a body without a successor":      qualRecordFrame(qualRecordFrame([]byte(scopedIRA)), nil),
		"a body naming no target":         qualRecordFrame(nil, []byte("synthetic successor body")),
		"a body naming three targets":     qualRecordFrame(qualRecordFrame([]byte(scopedCDA), []byte(scopedFCA), []byte(scopedIRA)), []byte("b")),
		"targets out of order":            qualRecordFrame(qualRecordFrame([]byte(scopedPR), []byte(scopedPA)), []byte("b")),
		"a target named twice":            qualRecordFrame(qualRecordFrame([]byte(scopedPA), []byte(scopedPA)), []byte("b")),
		"an empty target":                 qualRecordFrame(qualRecordFrame([]byte(scopedIRA), nil), []byte("b")),
		"a target that is no known role":  qualRecordFrame(qualRecordFrame([]byte("Another Authority")), []byte("b")),
		"the admission lineage authority": qualRecordFrame(qualRecordFrame([]byte(scopedIPAA)), []byte("b")),
	} {
		bad := w.proposal(sp228Recovery, sp228Token, payload)
		w.claim(bad, false, scopedIRA)
		w.refused(label, errGovernedActionRecord, func() error { _, err := w.submit(bad, valid); return err })
	}

	w.expect(sp228Token, nil, nil)
	require.Zero(t, w.nonces[string(p.subject)+sp228Recovery], "no counter step")
	admitted, err := w.submit(p, valid)
	require.NoError(t, err, "the exact proposal with both certificates is admitted")
	w.expect(sp228Token, nil, [][]byte{admitted})
	w.refused("the same proposal again", errGovernedActionRecord, func() error { _, e := w.g.proposeAdmitted(w.ctx, p, valid); return e })
}
