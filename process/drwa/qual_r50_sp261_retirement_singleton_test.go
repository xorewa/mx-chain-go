package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Real GAS / canonical aggregate and committed store, with the existing
// TEST ONLY generic action host. No actual retirement effect is supplied;
// this is an observation of the native record owner's singleton predicate.
func TestQualR50SP261RetirementSingletonReadback(t *testing.T) {
	f := qualGovernedActionNew(t)
	f.p.class = []byte("RETIRE_PROGRAM")
	f.initialize(t)
	id := f.propose(t)
	_, err := f.g.readRetirementSingleton(f.p.token, id)
	require.ErrorIs(t, err, errTerminalEvidenceReadback)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 105)
	require.NoError(t, f.g.authorize(f.x, id, []byte("synthetic-full-authorize")))
	_, err = f.g.readRetirementSingleton(f.p.token, id)
	require.ErrorIs(t, err, errTerminalEvidenceReadback)
	require.NoError(t, f.g.start(f.x, id, []byte("synthetic-current-start")))
	f.commit(t)
	root, journal := qualSP224State(t, f.s)
	r, err := f.g.readRetirementSingleton(f.p.token, id)
	require.NoError(t, err)
	require.Equal(t, "IN_PROGRESS", r.status)
	require.Equal(t, id, r.id)
	require.Equal(t, f.p.token, r.proposal.token)
	after, afterJournal := qualSP224State(t, f.s)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	var unavailable *governedActionRecords
	_, err = unavailable.readRetirementSingleton(f.p.token, id)
	require.ErrorIs(t, err, errTerminalEvidenceReadback)
	_, err = f.g.readRetirementSingleton(f.p.token, nil)
	require.ErrorIs(t, err, errTerminalEvidenceReadback)
	// A second ordinary administrative work item is outstanding. It is
	// counted as live and does not make the retirement singleton true.
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 106)
	f.p.class = []byte("synthetic-class")
	f.p.earliest, f.p.until = 111, 126
	f.initialize(t)
	f.propose(t)
	_, err = f.g.readRetirementSingleton(f.p.token, id)
	require.ErrorIs(t, err, errTerminalEvidenceReadback)
}
