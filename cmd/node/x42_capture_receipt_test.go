package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// The seal-time procedure supplies a receipt directory. The normal test suite
// has no deployment capture, so this test runs only for that explicit input.
func TestX42CaptureReceiptTransport(t *testing.T) {
	directory := os.Getenv("X42_CAPTURE_RECEIPT")
	if directory == "" {
		t.Skip("seal-time capture receipt not supplied")
	}
	raw, err := os.ReadFile(filepath.Join(directory, "startup-persisted-with-provenance.toml"))
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(raw, []byte("# SAMPLE — SYNTHETIC — loopback localnet only; does not satisfy authenticated deployment inputs (entry 296)\n")) ||
		bytes.HasPrefix(raw, []byte("# SYNTHETIC — loopback localnet only; does not satisfy authenticated deployment inputs (entry 296)\n")))
	var record drwaStartupRecordInput
	require.NoError(t, toml.NewDecoder(bytes.NewReader(raw)).Strict(true).Decode(&record))
	require.Equal(t, "persisted", record.Mode)
	receiptRaw, err := os.ReadFile(filepath.Join(directory, "DESCRIPTORS.json"))
	require.NoError(t, err)
	var receipt struct {
		Label string `json:"label"`
		Roles map[string]struct {
			RetainedCapture      string `json:"retained_capture"`
			OriginalDatabasePath string `json:"original_database_path"`
			SHA                  string `json:"sha256_python"`
			Bytes                int64  `json:"bytes"`
		} `json:"roles"`
	}
	require.NoError(t, json.Unmarshal(receiptRaw, &receipt))
	require.True(t, strings.Contains(receipt.Label, "SYNTHETIC") && strings.Contains(receipt.Label, "loopback localnet only"))
	require.NotEmpty(t, record.Roles)
	require.Len(t, receipt.Roles, len(record.Roles))
	for _, role := range record.Roles {
		id := filepath.Base(filepath.Dir(filepath.Dir(role.OriginalDatabasePath)))
		entry, ok := receipt.Roles[id]
		require.True(t, ok, "missing role %s", id)
		require.Equal(t, role.OriginalDatabasePath, entry.OriginalDatabasePath)
		require.Equal(t, entry.SHA, role.Provenance.SHA256)
		require.Equal(t, entry.Bytes, role.Provenance.Bytes)
		member := role.Provenance
		member.Path = entry.RetainedCapture
		pin, err := readDRWAPersistedProvenancePin(member)
		require.NoError(t, err, "role %s", id)
		require.Equal(t, entry.SHA, fmt.Sprintf("%x", pin), "role %s", id)
		t.Logf("node startup reader %s %x %d", id, pin, entry.Bytes)
	}
}
