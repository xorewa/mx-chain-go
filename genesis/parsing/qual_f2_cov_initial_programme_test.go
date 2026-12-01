//go:build linux

package parsing

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// This non-parallel test temporarily limits only its own test process.
// It restores the limit and releases all descriptors before returning.
func TestQualF2ProgrammeInputOpenFailureReturnsNoEvidence(t *testing.T) {
	raw := qualStageARaw(t)
	path := filepath.Join(t.TempDir(), "programme")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	inputs := []config.DRWAInitialProgrammeInput{{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}}
	limits := qualStageALimits()
	var original syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &original))
	limited := original
	if limited.Cur > 32 {
		limited.Cur = 32
	}
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limited))
	defer func() { require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &original)) }()
	var held []*os.File
	defer func() {
		for _, f := range held {
			require.NoError(t, f.Close())
		}
	}()
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			require.ErrorIs(t, err, syscall.EMFILE)
			break
		}
		held = append(held, f)
	}

	// The metadata and integrity pin are valid; only opening a descriptor
	// is unavailable. The loader must give back the OS error and no evidence.
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.EqualValues(t, len(raw), info.Size())
	evidence, err := LoadDRWAInitialProgrammeInputs(inputs, limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.ErrorIs(t, err, syscall.EMFILE)
	require.Nil(t, evidence)
}
