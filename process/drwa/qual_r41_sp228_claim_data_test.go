package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Structural comparison of two detached synthetic claim documents. Nothing
// is signed, installed, verified as real authority, admitted, or executed.
func TestQualR41SP228ClaimDocumentOrder(t *testing.T) {
	r := scopedAuthorityRequest{use: scopedProgrammeRecovery, domain: []byte("document network"),
		scope: []byte("document scope"), subject: []byte("document subject"),
		action: []byte("document action"), owner: []byte("document owner"), digest: []byte("document commitment")}
	e := &scopedSyntheticClaimEvidence{claim: "UNAVAILABLE", lostRoles: []string{"role A", "role B"},
		domain: r.domain, scope: r.scope, subject: r.subject, action: r.action, owner: r.owner, digest: r.digest}
	v := scopedAuthorityView{claim: e.claim, lostRoles: []string{"role A", "role B"},
		memberRule: scopedSyntheticThresholdOnly, syntheticClaim: e}

	require.True(t, scopedSyntheticRecoveryClaimAdmitted(r, v))
	// A differently ordered document is not this exact evidence. These
	// labels are inert test data, not an adopted recovery class mapping.
	v.lostRoles = []string{"role B", "role A"}
	require.False(t, scopedSyntheticRecoveryClaimAdmitted(r, v))
}
