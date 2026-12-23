package processing

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC-FIXTURE: this probes a local candidate read; it asserts no chain value.
func TestY05SyntheticFixtureLocalActivationClass(t *testing.T) {
	cause := errors.New("local candidate prerequisite unavailable")
	err := selectedMetaActivationFault(cause)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

// SYNTHETIC-FIXTURE: a torn local descriptor is a node-local read fault.
func TestY05SyntheticFixtureLocalProvenanceEOFFault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic")
	require.NoError(t, os.WriteFile(path, []byte("synthetic"), 0600))
	entry, err := os.Stat(path)
	require.NoError(t, err)
	file := syntheticDRWAProvenanceFile{
		stat: func() (os.FileInfo, error) { return entry, nil },
		read: func([]byte, int64) (int, error) { return 0, io.EOF },
	}
	_, err = readDRWAProvenanceFile(file, entry, 16)
	err = drwaProvenanceReadError("synthetic", err)
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
