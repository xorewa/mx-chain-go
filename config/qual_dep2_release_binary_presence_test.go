package config

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached release metadata only, not an admitted startup or running binary.
func TestDep2StartupReleaseBinaryPresence(t *testing.T) {
	payload := []byte("ordinary unit specimen")
	meta := DRWAStartupReleaseBinary{}
	require.False(t, meta.Present())
	meta.Bytes = int64(len(payload))
	require.False(t, meta.Present())
	meta.Digest = sha256.Sum256(payload)
	require.True(t, meta.Present())
	meta.Bytes = 0
	require.False(t, meta.Present())
}
