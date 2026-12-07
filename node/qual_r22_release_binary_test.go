//go:build linux

package node

import (
	"crypto/sha256"
	"io"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A release selection for an unavailable size or digest cannot describe the
// actual executing image. This test does not acquire a protected role.
func TestQualR22ExecutingBinaryRequiresExactImage(t *testing.T) {
	file, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(h, file)
	require.NoError(t, err)
	pin := config.DRWAStartupReleaseBinary{Bytes: n}
	copy(pin.Digest[:], h.Sum(nil))
	observed, err := verifyExecutingReleaseBinary(pin)
	require.NoError(t, err)
	require.Equal(t, n, observed.Size())

	wrongSize := pin
	wrongSize.Bytes++
	observed, err = verifyExecutingReleaseBinary(wrongSize)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Nil(t, observed)
	otherRelease := pin
	otherRelease.Digest = sha256.Sum256([]byte("other ordinary image"))
	observed, err = verifyExecutingReleaseBinary(otherRelease)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Nil(t, observed)
}

// Native startup without procfs cannot observe its running image. The
// existing private mount-test namespace leaves the host and its procfs alone.
func TestQualR22ExecutingBinaryRequiresAvailableProcFS(t *testing.T) {
	originalNamespace(t, func(a *assert.Assertions) {
		if !originalTmpfs(a, "/proc") {
			return
		}
		defer func() { a.NoError(unix.Unmount("/proc", unix.MNT_DETACH)) }()
		_, err := verifyExecutingReleaseBinary(config.DRWAStartupReleaseBinary{Digest: [32]byte{1}, Bytes: 1})
		a.ErrorIs(err, os.ErrNotExist)
	})
}
