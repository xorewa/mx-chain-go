package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP238Z6StartupClassMetadataClone(t *testing.T) {
	t.Run("copies public metadata independently", func(t *testing.T) {
		// Synthetic local metadata only, not an admitted class registry.
		first := DRWAActionClass{Name: "fixture-one", SubjectKind: 1, TokenAffecting: true}
		second := DRWAActionClass{Name: "fixture-two", SubjectKind: 2}
		original := &DRWAInitialProgrammeStartup{
			Minimum: DRWAMinimumGenesis{ActionClasses: []DRWAActionClass{first, second}},
		}
		cloned := original.Clone()
		require.Equal(t, []DRWAActionClass{first, second}, cloned.Minimum.ActionClasses)

		updated := DRWAActionClass{Name: "fixture-local-update", SubjectKind: 3}
		original.Minimum.ActionClasses[0] = updated
		require.Equal(t, []DRWAActionClass{first, second}, cloned.Minimum.ActionClasses)
		cloned.Minimum.ActionClasses[1].Name = "fixture-copy-update"
		require.Equal(t, []DRWAActionClass{updated, second}, original.Minimum.ActionClasses)
	})
	t.Run("preserves absent and empty metadata", func(t *testing.T) {
		absent := &DRWAInitialProgrammeStartup{}
		require.Nil(t, absent.Clone().Minimum.ActionClasses)
		empty := &DRWAInitialProgrammeStartup{
			Minimum: DRWAMinimumGenesis{ActionClasses: []DRWAActionClass{}},
		}
		require.NotNil(t, empty.Clone().Minimum.ActionClasses)
		require.Empty(t, empty.Clone().Minimum.ActionClasses)
		var nilStartup *DRWAInitialProgrammeStartup
		require.Nil(t, nilStartup.Clone())
	})
}
