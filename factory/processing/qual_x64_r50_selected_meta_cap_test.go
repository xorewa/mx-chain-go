package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50SelectedMetaStorageCapRequiresBothNativeBudgets(t *testing.T) {
	pcf := &processComponentsFactory{drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{}}
	require.Zero(t, pcf.drwaSelectedMetaStorageCap(1024),
		"a missing aggregate bound cannot authorize a local selected-history cache")
	pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes = 2048
	require.Zero(t, pcf.drwaSelectedMetaStorageCap(1024),
		"a missing retained-byte bound cannot authorize that cache")
	pcf.drwaInitialProgrammeStartup.Limits.RetainedBytes = 512
	require.Equal(t, 512, pcf.drwaSelectedMetaStorageCap(1024),
		"the installed retained-byte limit also caps a larger requested window")
}
