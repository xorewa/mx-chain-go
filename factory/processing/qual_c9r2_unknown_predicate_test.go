package processing

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C9 round 2: only a persisted shard's finality-import snapshot refusal is an
// unknown registry disposition. A pending read or an overtaken selection
// keeps its deferral, and a native start never holds. Y21 audit of
// 1a1725cc2bc4 (H2): of those refusals only a record this node does not hold
// and a snapshot not at this node's current selection hold; a bare
// finality-import refusal, and a node-local fault without either mark, stop.
func TestQualC9R2UnknownPredicateClasses(t *testing.T) {
	shard := uint32(0)
	base := drwa.NativeWorkPending(errors.New("labelled synthetic pending registry read"))
	// Labelled synthetic composition: a pending read joined with the
	// finality-import refusal. No current producer joins the two; the
	// predicate still keeps the pending deferral.
	pending := errors.Join(drwa.ErrFinalityImport, base)
	require.ErrorIs(t, pending, drwa.ErrFinalityImport)
	require.ErrorIs(t, pending, vm.ErrDRWANativeWorkPending)
	advanced := fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errSettledSelectionAdvanced)
	for _, c := range []struct {
		name      string
		persisted bool
		err       error
		unknown   bool
	}{
		{"persisted finality import", true, drwa.ErrFinalityImport, false},
		{"persisted record not held", true, vm.DRWALocalRecordFault("labelled", drwa.ErrFinalityImport, errRegistryHistoryNotHeld), true},
		{"persisted selection not current", true, fmt.Errorf("%w: %w", drwa.ErrFinalityImport, errRegistrySnapshotNotCurrent), true},
		{"persisted node-local fault", true, vm.DRWALocalRecordFault("labelled", drwa.ErrFinalityImport), false},
		{"persisted configuration fault", true, vm.DRWAConfigFault("labelled", drwa.ErrFinalityImport), false},
		{"native start record not held", false, vm.DRWALocalRecordFault("labelled", drwa.ErrFinalityImport, errRegistryHistoryNotHeld), false},
		{"persisted pending read", true, pending, false},
		{"persisted overtaken selection", true, advanced, false},
		{"persisted other refusal", true, vm.ErrDRWAExecution, false},
		{"native start finality import", false, drwa.ErrFinalityImport, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := &drwaFinalityEvidence{}
			if c.persisted {
				e.persistedRegistryShard = &shard
			}
			require.Equal(t, c.unknown, e.registryOriginsUnknown(c.err, "labelled step", nil))
			require.Equal(t, c.unknown, e.registryOriginsUnknownHeld)
			require.False(t, e.registryOriginsUnknown(nil, "labelled step", nil))
			require.False(t, e.registryOriginsUnknownHeld, "a known snapshot ends the hold")
		})
	}
}
