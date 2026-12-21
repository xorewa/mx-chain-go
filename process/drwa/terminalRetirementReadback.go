package drwa

import "bytes"

// readRetirementSingleton observes the existing GAS record and the exact
// canonical token aggregate together, from the metachain's executing store.
// It counts protected and ordinary members. This neither starts retirement
// nor cancels other actions, interprets the immutable class payload, or
// authorizes a seal. The owning retirement operation must bind the returned
// record to its retained source/CEB/closure and recheck in its own journal.
func (g *governedActionRecords) readRetirementSingleton(token, action []byte) (*governedActionRecord, error) {
	if g == nil || g.codec == nil || g.codec.state == nil {
		return nil, errTerminalEvidenceReadback
	}
	r, _, _, err := g.load(action)
	if err != nil || r.status != "IN_PROGRESS" || r.expiry != 0 ||
		string(r.proposal.class) != "RETIRE_PROGRAM" || !bytes.Equal(r.proposal.token, token) {
		return nil, keepNodeLocalFault(err, errTerminalEvidenceReadback)
	}
	set, err := g.liveTokenActions(token)
	if err != nil || set.total != 1 || !bytes.Equal(set.members[0].id, r.id) ||
		set.members[0].protected != r.protected {
		return nil, keepNodeLocalFault(err, errTerminalEvidenceReadback)
	}
	return r, nil
}
