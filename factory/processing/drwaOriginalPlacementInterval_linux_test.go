//go:build linux

package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalOutputNeverPlacesSubstitutedStage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	parent, err := drwaIdentityPath(path)
	require.NoError(t, err)
	final := filepath.Join(parent, drwaOriginalGenerationProvenanceKey)
	outside := t.TempDir()
	verified := fixture.db.values[drwaOriginalGenerationProvenanceKey]
	var decoy string
	var observedPlacement bool
	stageNames, err := filepath.Glob(filepath.Join(parent, drwaOutputStagePrefix+"*"))
	require.NoError(t, err)
	require.Empty(t, stageNames)

	err = publishSyntheticOriginalOutput(fixture, func(step string) error {
		switch step {
		case "before placement":
			stages, globErr := filepath.Glob(filepath.Join(parent, drwaOutputStagePrefix+"*"))
			require.NoError(t, globErr)
			decoy = filepath.Join(parent, drwaOutputStagePrefix+"UNTRUSTED")
			if len(stages) != 0 {
				// Exercise the same substitution against a named-stage build.
				require.Len(t, stages, 1)
				decoy = stages[0]
				require.NoError(t, os.Rename(decoy, decoy+".held"))
			}
			require.NoError(t, os.Symlink(outside, decoy))
		case "set renamed", "set linked", "identity directory synced", "set verified":
			observedPlacement = true
			placed, statErr := os.Lstat(final)
			require.NoError(t, statErr)
			if assert.True(t, placed.Mode().IsRegular(), "unverified entry at the final name after %s", step) {
				stored, readErr := os.ReadFile(final)
				require.NoError(t, readErr)
				assert.Equal(t, verified, stored, "unverified bytes at the final name after %s", step)
			}
		}
		return nil
	})
	require.True(t, observedPlacement)
	require.NoError(t, err)
	link, err := os.Readlink(decoy)
	require.NoError(t, err)
	require.Equal(t, outside, link, "publisher must also leave the competing entry untouched")
}
