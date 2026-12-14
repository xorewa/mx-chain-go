package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	processing "github.com/multiversx/mx-chain-go/factory/processing"
)

func TestQualX39C7CLIRequiresExactPinnedBundle(t *testing.T) {
	startup := &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{AggregateBytes: 4096}}
	sources, err := readC7BundleSources("", startup)
	require.NoError(t, err)
	require.Nil(t, sources)

	for _, anchor := range []string{"missing", "0:8:/tmp/absent", "abc:0:/tmp/absent"} {
		_, err = readC7BundleSources(anchor, startup)
		require.ErrorIs(t, err, processing.ErrC7Bundle)
	}
	_, err = readC7BundleSources("abc:1:/tmp/absent", nil)
	require.ErrorContains(t, err, "authenticated startup and bundle size bound unavailable")
	_, err = readC7BundleSources("abc:4097:/tmp/absent", startup)
	require.ErrorContains(t, err, "invalid pin or bundle size")
	missing := filepath.Join(t.TempDir(), "missing-bundle.json")
	missingHash := sha256.Sum256([]byte("SYNTHETIC-TEST missing bundle"))
	_, err = readC7BundleSources(fmt.Sprintf("%s:%d:%s", hex.EncodeToString(missingHash[:]), 32, missing), startup)
	require.ErrorContains(t, err, "missing or mismatched pinned file")
	require.NotContains(t, err.Error(), missing)

	path := filepath.Join(t.TempDir(), "bundle.json")
	raw := []byte(`{"kind":"C7"}`)
	require.NoError(t, os.WriteFile(path, raw, 0600))
	digest := sha256.Sum256(raw)
	anchor := fmt.Sprintf("%s:%d:%s", hex.EncodeToString(digest[:]), len(raw), path)
	_, err = readC7BundleSources(anchor, startup)
	require.ErrorIs(t, err, processing.ErrC7Bundle)
	require.ErrorContains(t, err, "startup digest")

	raw[0] = '['
	require.NoError(t, os.WriteFile(path, raw, 0600))
	_, err = readC7BundleSources(anchor, startup)
	require.ErrorContains(t, err, "missing or mismatched pinned file")

	// The decoded JSON value is unchanged, but the pinned raw bytes are not.
	withNewline := []byte("{\"kind\":\"C7\"}\n")
	require.JSONEq(t, `{"kind":"C7"}`, string(withNewline))
	require.NoError(t, os.WriteFile(path, withNewline, 0600))
	_, err = readC7BundleSources(anchor, startup)
	require.ErrorContains(t, err, "missing or mismatched pinned file")
}

func TestQualX39C7ConfiguredCLIRefusesBundleWithoutStartup(t *testing.T) {
	dir := sp259OrdinaryFixture(t, nil)
	err := sp259OrdinaryRunCLI(t, dir, "--"+drwaC7Bundle.Name, "not-a-pin")
	require.ErrorIs(t, err, processing.ErrC7Bundle)
	require.ErrorContains(t, err, "authenticated startup and bundle size bound unavailable")
	require.NoDirExists(t, filepath.Join(dir, "db"))
}
