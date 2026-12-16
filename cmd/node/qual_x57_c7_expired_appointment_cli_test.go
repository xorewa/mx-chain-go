package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	processing "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet/in-process only; no authentic-source credit (entry
// 296). The production CLI consumes the owner-306 pinned bytes, then refuses
// the expired owner-303 appointment because no current custody source exists.
func TestX57C7ConfiguredExactAppointmentRefusesExpiredCustody(t *testing.T) {
	path, err := filepath.Abs("../../factory/processing/testdata/x57_c7_approved_joined_bundle.json")
	require.NoError(t, err)
	path, err = filepath.EvalSymlinks(path)
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	pin := sha256.Sum256(raw)
	require.Equal(t, "1617857824ab621322cc48db09460053a0f3acf8314d34741e7a4be5d6b1be9a", hex.EncodeToString(pin[:]))
	digest, err := hex.DecodeString("af1f48c5d20bcc95cf380e812b751edee42bd938da40c80261959f8b1feddc67")
	require.NoError(t, err)
	var recordDigest [32]byte
	copy(recordDigest[:], digest)
	startup := &config.DRWAInitialProgrammeStartup{RecordDigest: recordDigest,
		Limits: config.DRWAInitialProgrammeLimits{AggregateBytes: len(raw)}}
	anchor := fmt.Sprintf("%x:%d:%s", pin, len(raw), path)
	sources, err := readC7BundleSources(anchor, startup)
	require.NoError(t, err)
	require.NotNil(t, sources)
	err = sources.VerifyC7Appointment(startup)
	require.ErrorIs(t, err, processing.ErrC7BundleTrust)
	require.ErrorContains(t, err, "appointment process expired")
}
