package processing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// newDRWAFinalityImport on a factory-built metachain node, with one limit of
// the node's startup record made unusable at a time: the construction of the
// node's DRWA owners is refused with the error of the owner that needs the
// limit, and no owner set is returned. The control is the same call with the
// node's own limits.
func TestQualSP238MetaOwnersConstructionRefusesUnusableLimits(t *testing.T) {
	build := func() *qualSP238HLease {
		genesis, _ := qualSP238HGenesis(t)
		return qualSP238HLeaseNew(t, genesis)
	}
	w := build()
	owners, err := w.node.pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err, "the control: the node's own limits")
	require.NotNil(t, owners)

	for label, change := range map[string]func(l *config.DRWAInitialProgrammeLimits, persisted *bool){
		"no aggregate bound (the convergence host's evidence bound)": func(l *config.DRWAInitialProgrammeLimits, _ *bool) { l.AggregateBytes = 0 },
		"persisted limits with no record count":                      func(l *config.DRWAInitialProgrammeLimits, p *bool) { l.Records, *p = 0, true },
		"persisted limits with no retained bytes":                    func(l *config.DRWAInitialProgrammeLimits, p *bool) { l.RetainedBytes, *p = 0, true },
		"persisted limits with no rate":                              func(l *config.DRWAInitialProgrammeLimits, p *bool) { l.NewRecordsPerEpoch, *p = 0, true },
		"limits that are not the ones the genesis committed":         func(l *config.DRWAInitialProgrammeLimits, _ *bool) { l.Records++ },
		"no field bound":  func(l *config.DRWAInitialProgrammeLimits, _ *bool) { l.FieldBytes = 0 },
		"no role bound":   func(l *config.DRWAInitialProgrammeLimits, _ *bool) { l.RoleBytes = 0 },
		"no member bound": func(l *config.DRWAInitialProgrammeLimits, _ *bool) { l.Members = 0 },
	} {
		w := build()
		startup := *w.node.pcf.drwaInitialProgrammeStartup
		change(&startup.Limits, &startup.Persisted)
		w.node.pcf.drwaInitialProgrammeStartup = &startup
		owners, err := w.node.pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
		t.Logf("SP2-38_OWNERS_REFUSAL %s: %v", label, err)
		require.Error(t, err, label)
		require.Nil(t, owners, label)
	}
}
