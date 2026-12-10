package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type defectsSP261OrdinaryWork struct {
	qualR50TerminalWork
	steps []terminalAdminLastUseStep
}

func (s *defectsSP261OrdinaryWork) ReadTerminalCapabilityWork(step terminalAdminLastUseStep) (terminalAdminCapabilityWork, error) {
	s.steps = append(s.steps, step)
	return s.qualR50TerminalWork.ReadTerminalCapabilityWork(step)
}

// Package 61.2: local ordinary-state comparison only. The retained D4
// authority fixture is deliberately unavailable; no canonical evidence or
// positive reconciliation is supplied. The terminal step is a read-only
// component call, not a role operation or a selected closure plan.
func TestQualDefectsSP261OrdinaryStateAcrossUnavailableD4(t *testing.T) {
	store, roots, source, observation := qualR50D4WriterFixture(t, "")
	// Independent ordinary native account control, without the D4 fixture.
	control := qualRegistrationStore(t, 1)
	for _, db := range []*qualNativeStore{control, store} {
		require.NoError(t, qualContainmentBalance(db, 173))
		_, err := db.Commit()
		require.NoError(t, err)
	}
	ordinaryRecord := func(db *qualNativeStore) []byte {
		t.Helper()
		qualAssertContainmentBalance(t, db, 173)
		acc, err := db.GetExistingAccount(qualContainmentAddress)
		require.NoError(t, err)
		raw, err := roots.codec.marshaller.Marshal(acc.(state.UserAccountHandler))
		require.NoError(t, err)
		require.NotEmpty(t, raw)
		return bytes.Clone(raw)
	}
	expected := ordinaryRecord(control)
	require.Equal(t, expected, ordinaryRecord(store))
	root, journal := qualSP224State(t, store)
	require.NotEmpty(t, root)
	require.Zero(t, journal)
	unchanged := func(db *qualNativeStore) {
		t.Helper()
		require.Equal(t, expected, ordinaryRecord(db))
		after, afterJournal := qualSP224State(t, db)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}

	clock := qualHeaderTimeOwner(t)
	clockSource := qualClockSource(clock, store)
	ctx := qualGovernedContext(t, clock, 1, 105)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	source.deny = true
	origin := roots.codec.hasher.Compute("TEST ONLY unavailable D4 source")
	require.ErrorIs(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := stageOwnedTerminalReconciliation(op, roots, clockSource, ctx, source, host, observation, origin, []byte("TEST ONLY unavailable observation"))
		return []*vmcommon.VMOutput{out}, e
	}), errReconciliationReadback)
	require.Equal(t, 1, source.seen, "the retained owner reached the unavailable authority boundary")
	unchanged(store)
	records := &pendingFinalRecords{codec: roots.codec, boundary: boundary, host: host}
	_, err = readNativeTerminalReconciliationFinal(records, observation.subject)
	require.ErrorIs(t, err, errReconciliationReadback)
	unchanged(store)
	reader := &qualR50D4Source{p: source.facts.requirement, pendingObservation: true}
	require.ErrorIs(t, readReconciliation(clockSource, ctx, reader, observation.subject), errReconciliationReadback)
	require.Equal(t, 1, reader.reads)
	unchanged(store)

	head := source.facts.head
	head.binding.Action = roots.codec.hasher.Compute("TEST ONLY terminal action")
	step := terminalAdminLastUseStep{binding: head.binding, planHash: roots.codec.hasher.Compute("TEST ONLY plan"),
		semanticsHash: head.semanticsHash, index: 1, capability: core.ESDTRoleLocalMint}
	work := &defectsSP261OrdinaryWork{qualR50TerminalWork: qualR50TerminalWork{work: terminalAdminCapabilityWork{binding: step.binding,
		planHash: step.planHash, semanticsHash: step.semanticsHash, index: step.index, capability: step.capability}}}
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, work), errTerminalAdminLastUse)
	require.Equal(t, []terminalAdminLastUseStep{step}, work.steps)
	require.Zero(t, work.supplyReads)
	unchanged(store)
	unchanged(qualSP224Reopen(t, store))
}
