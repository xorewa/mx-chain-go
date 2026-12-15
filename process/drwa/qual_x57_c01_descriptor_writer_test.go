package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Test only: these are the three proposed dependency materials, not a complete
// CEB or an installed semantic interpreter. The exact raw input is pinned.
func TestX57C01ProposedDescriptorNativeWriter(t *testing.T) {
	path := os.Getenv("DRWA_X57_C01_ARTIFACT")
	if path == "" {
		path = "testdata/x57_c01_proposed_dependencies.json"
	}
	require.NotEmpty(t, path)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, "2bfa05d55ea849f4254c9956d6c8347a13a97381657ba4e13e3a9158669827d2", hex.EncodeToString(sum[:]))
	var proposal struct {
		Dependencies []struct {
			Kind        string `json:"kind"`
			IDHex       string `json:"id_hex"`
			VersionHex  string `json:"version_hex"`
			MaterialHex string `json:"material_hex"`
			HashHex     string `json:"hash_hex"`
		} `json:"dependencies"`
	}
	require.NoError(t, json.Unmarshal(raw, &proposal))
	require.Len(t, proposal.Dependencies, 3)
	store := qualRegistrationStore(t, 0)
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
		Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096,
	})
	require.NoError(t, err)
	for _, entry := range proposal.Dependencies {
		id, e := hex.DecodeString(entry.IDHex)
		require.NoError(t, e)
		version, e := hex.DecodeString(entry.VersionHex)
		require.NoError(t, e)
		material, e := hex.DecodeString(entry.MaterialHex)
		require.NoError(t, e)
		hash, e := hex.DecodeString(entry.HashHex)
		require.NoError(t, e)
		ref := LocalDependencyReference{Kind: []byte(entry.Kind), ID: id, Version: version, Hash: hash}
		require.NoError(t, gate.installDependency(ref, material))
		key, e := gate.codec.frame(ref.Kind, ref.ID, ref.Version)
		require.NoError(t, e)
		_, got, e := gate.replica(append([]byte(currentLocalDependencyPrefix), key...))
		require.NoError(t, e)
		require.Equal(t, material, got)
		require.NotEmpty(t, material)
		journal := store.JournalLen()
		variant := bytes.Clone(material)
		variant[len(variant)-1] ^= 1
		require.ErrorIs(t, gate.installDependency(ref, variant), errCurrentLocalDependency)
		require.Equal(t, journal, store.JournalLen())
		_, unchanged, e := gate.replica(append([]byte(currentLocalDependencyPrefix), key...))
		require.NoError(t, e)
		require.Equal(t, material, unchanged)
	}
}
