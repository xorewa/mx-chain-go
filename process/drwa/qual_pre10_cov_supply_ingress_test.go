package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// This fixture verifies detached input decoding, not authority or execution.
// The original signed synthetic request is unchanged when the independent
// physical limit becomes unavailable.
func TestQualPre10CovVerifiedInitialSupplyRequiresPhysicalLimit(t *testing.T) {
	o := newClaudeR31P3Originals(t)
	callData, _, _, body := o.payload(t)
	tx, source, hash := o.authenticate(t, o.sender, callData)
	outer := o.outer(t, tx, hash)
	header := &HeaderTimeContext{}
	ready := &nativeFirstSupplyIngress{setup: o.w.setup, holder: o.w.admission,
		resources: &f09ResourceOwner{}, policy: &f6UnavailableSupplyActionPolicy{}, programme: &f09ProgrammeOwner{}}
	limits := claudeF09P3Limits()
	root, journal := qualSP224State(t, o.w.store)
	checkPreserved := func() {
		t.Helper()
		after, afterJournal := qualSP224State(t, o.w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	control, err := ready.VerifiedInitialSupply(header, tx, source, outer, limits)
	checkPreserved()
	require.NoError(t, err)
	require.Equal(t, body, control.body)
	require.Equal(t, o.sender, control.inner.CallerAddr)
	require.Equal(t, o.sender, control.inner.RecipientAddr)

	unavailable := limits
	unavailable.argumentBytes = 0
	refused, err := ready.VerifiedInitialSupply(header, tx, source, outer, unavailable)
	checkPreserved()
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeInitialSupply{}, refused)
	again, err := ready.VerifiedInitialSupply(header, tx, source, outer, limits)
	checkPreserved()
	require.NoError(t, err)
	require.Equal(t, control, again)
	after, afterJournal := qualSP224State(t, o.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
