package factory

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// Ordinary test-scoped storage construction with snapshots enabled covers
// the real native trie-pruning owner. The metadata snapshot is checked
// against the service's constructed roster, not treated as a D16 count.
func TestQualD16OrdinaryTriePruningOwner(t *testing.T) {
	for _, lookup := range []bool{false, true} {
		name := "pruning"
		if lookup {
			name = "history"
		}
		t.Run(name, func(t *testing.T) {
			args := createMockArgument(t)
			args.CaptureOriginalStorageOwnership = true
			args.Config.StateTriesConfig.SnapshotsEnabled = true
			args.Config.DbLookupExtensions.Enabled = lookup
			factory, err := NewStorageServiceFactory(args)
			require.NoError(t, err)
			service, err := factory.CreateForShard()
			require.NoError(t, err)
			defer func() { require.NoError(t, service.CloseAll()) }()

			storers := service.GetAllStorers()
			require.NotNil(t, storers[dataRetriever.UserAccountsUnit])
			origins, available := factory.OriginalStorageOwnership().Snapshot(service, args.PathManager.DatabasePath())
			require.True(t, available)
			require.Len(t, origins, len(storers))
			seen := 0
			for _, origin := range origins {
				if origin.Unit == dataRetriever.UserAccountsUnit {
					require.Equal(t, OriginalPlacementWithin, origin.Placement)
					seen++
				}
			}
			require.Equal(t, 1, seen)
		})
	}
}
