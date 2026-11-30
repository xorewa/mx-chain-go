package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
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

// A metachain node whose execution shards are too many for the record of a
// creator's withheld results to fit the node's record bound refuses to start
// (owner decision 80, answer 21; registrationEffectsOwner.go
// holdsEveryWithheldRecord): newDRWAFinalityImport returns the registration
// effects' error and no owner set. With the lease world's record bound the
// boundary is measured between 11 shards (the control: the owners are
// built) and 12.
func TestQualSP238MetaOwnersConstructionRefusesMoreShardsThanTheWithheldRecordHolds(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	for shards, admitted := range map[uint32]bool{11: true, 12: false} {
		w := qualSP238HLeaseNew(t, genesis)
		w.node.pcf.bootstrapComponents = &qualG25Bootstrap{BootstrapComponentsHolder: w.node.pcf.bootstrapComponents,
			coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId, NoShards: shards}}
		owners, err := w.node.pcf.newDRWAFinalityImport(w.node.user, &processMocks.HeaderValidatorMock{})
		t.Logf("SP2-38_OWNERS_SHARDS %d shards, record bound %d: %v", shards, w.node.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes, err)
		if admitted {
			require.NoError(t, err, "%d shards", shards)
			require.NotNil(t, owners, "%d shards", shards)
			continue
		}
		require.ErrorIs(t, err, drwa.ErrRegistrationEffects, "%d shards", shards)
		require.Nil(t, owners, "%d shards", shards)
	}
}
