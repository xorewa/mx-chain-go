//go:build linux && amd64

package processing

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestX50OriginalOutputPublishRefusesContendedIdentityLockWithoutPublishing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	fixture := openSyntheticOriginalOutput(t, path, 1, true)
	raw := fixture.db.values[drwaOriginalGenerationProvenanceKey]

	t.Run("kernel refuses identity lock", func(t *testing.T) {
		filterX20KernelCall(t, unix.SYS_FLOCK, nil, unix.EWOULDBLOCK)
		err := fixture.unit.originalOutput.publish(raw, func(drwaProvenanceCaptureOpener) error {
			t.Fatal("verification must not run without the identity lock")
			return nil
		}, nil)
		require.ErrorIs(t, err, unix.EWOULDBLOCK)
	})
	requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
}
