package processing_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50BlockProcessorRefusesDetachedDRWAAttachments(t *testing.T) {
	for _, tc := range []struct {
		name string
		meta bool
		want error
	}{
		{name: "detached root replica carrier", want: drwa.ErrRootEffectivity},
		{name: "selected emergency shard route without native class", want: drwa.ErrEmergencyHead},
		{name: "missing emergency shard head", want: drwa.ErrEmergencyHead},
		{name: "missing emergency metachain head", meta: true, want: drwa.ErrEmergencyHead},
		{name: "detached root gas phase", meta: true, want: drwa.ErrInvalidRegistryRegistration},
		{name: "detached root phase outcome", meta: true, want: drwa.ErrInvalidRegistryRegistration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, lanetCovFaulted(t, tc.meta, tc.name), tc.want,
				"a detached DRWA owner must stop the real block-processor assembly")
		})
	}
}
