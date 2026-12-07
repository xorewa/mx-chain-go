package node

import (
	"crypto/sha256"
	"io"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestNativeOriginalExecutedReleaseBinary(t *testing.T) {
	// The actual executing test image is observed, never a synthetic
	// grant or a substitute role. This is only binary DATA qualification.
	f, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	defer f.Close()
	info, err := f.Stat()
	require.NoError(t, err)
	h := sha256.New()
	n, err := io.Copy(h, f)
	require.NoError(t, err)
	require.Equal(t, info.Size(), n)
	pin := config.DRWAStartupReleaseBinary{Bytes: n}
	copy(pin.Digest[:], h.Sum(nil))
	executed, err := verifyExecutingReleaseBinary(pin)
	require.NoError(t, err)
	require.True(t, sameExecutingReleaseBinary(executed))
	require.False(t, sameExecutingReleaseBinary(nil))
	_, err = verifyExecutingReleaseBinary(config.DRWAStartupReleaseBinary{})
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	// No acquired original process exists in this ordinary test runner.
	require.False(t, (*acquiredDRWAOriginal)(nil).verifyExecutedRelease(&config.DRWAInitialProgrammeStartup{ReleaseBinary: pin}))
}
