//go:build linux

package node

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// A temporary, locally seeded native storage fixture tests the restart
// preflight's read-only contract. It is not an original deployment, role
// grant, historical execution attestation or a running node.
func TestQualR22RestartPreflightRetainedIdentityAndExecutingImage(t *testing.T) {
	file, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	h := sha256.New()
	n, err := io.Copy(h, file)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	actual := config.DRWAStartupReleaseBinary{Bytes: n}
	copy(actual.Digest[:], h.Sum(nil))
	wrong := actual
	wrong.Bytes++
	// This is a labelled synthetic capture for the retained-identity preflight.
	// The fixture does not claim an original-generation execution attestation.
	capture := []byte("synthetic pinned original-generation capture for R22 preflight")
	capturePin := sha256.Sum256(capture)
	for _, tc := range []struct {
		name          string
		pin           config.DRWAStartupReleaseBinary
		provenancePin [32]byte
		wantErr       bool
	}{
		{"without release member", config.DRWAStartupReleaseBinary{}, capturePin, false},
		{"actual test executing image", actual, capturePin, false},
		{"different release size", wrong, capturePin, true},
		{"missing provenance pin", actual, [32]byte{}, true},
		{"mismatched provenance pin", actual, sha256.Sum256([]byte("different synthetic capture")), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := t.TempDir()
			chainID := []byte("qualification")
			path := filepath.Join(role, "db", string(chainID))
			mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			header, err := mar.Marshal(&block.MetaBlock{ChainID: chainID, RootHash: hasher.Compute("test genesis"), RandSeed: []byte{1}})
			require.NoError(t, err)
			genesisHash := hasher.Compute(string(header))
			domain, err := common.ComputeDRWANetworkDomain(chainID, genesisHash, hasher)
			require.NoError(t, err)
			raw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID, binary.BigEndian.AppendUint32(nil, 0), header, genesisHash, domain}})
			require.NoError(t, err)
			pin := sha256.Sum256(raw)
			_, err = drwa.DecodeDeploymentIdentity(raw, pin[:], chainID, 0,
				drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hasher)
			require.NoError(t, err)
			identityFile := filepath.Join(role, "identity")
			require.NoError(t, os.WriteFile(identityFile, raw, 0600))
			prior := &config.DRWAStartupConfiguration{RecordDigest: sha256.Sum256([]byte("test original startup record")),
				MainConfigDigest: sha256.Sum256([]byte("test loaded config")), RestartConfigDigest: sha256.Sum256([]byte("test restart config")), ReleaseBinary: tc.pin}
			selected := prior.Clone()
			selected.RecordDigest = sha256.Sum256([]byte("test restart record"))
			// Persist the existing six-digest local storage contract in
			// a real LevelDB, independent of the reader under test.
			pathDigest := sha256.Sum256([]byte(path))
			exclusionDigest := sha256.Sum256(nil)
			commitment := append([]byte{}, prior.RecordDigest[:]...)
			for _, digest := range [][32]byte{prior.MainConfigDigest, prior.RestartConfigDigest, pin, pathDigest, exclusionDigest} {
				commitment = append(commitment, digest[:]...)
			}
			unit := filepath.Join(path, drwa.DeploymentIdentityRecord)
			require.NoError(t, os.MkdirAll(unit, 0700))
			db, err := leveldb.OpenFile(unit, nil)
			require.NoError(t, err)
			require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), raw, nil))
			require.NoError(t, db.Put([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), commitment, nil))
			require.NoError(t, db.Close())
			capturePath := filepath.Join(unit, "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
			require.NoError(t, os.WriteFile(capturePath, capture, 0600))
			cfg := &config.Configs{FlagsConfig: &config.ContextFlagsConfig{WorkingDir: role, DbDir: role, BootstrapRoundIndex: math.MaxUint64},
				GeneralConfig: &config.Config{StoragePruning: config.StoragePruningConfig{NumActivePersisters: 4}}, ImportDbConfig: &config.ImportDbConfig{},
				DRWAInitialProgrammeCompanion: config.DRWAInitialProgrammeCompanion{PersistedProvenancePin: tc.provenancePin, OriginalRoleBound: true},
				DRWAInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{Persisted: true, OriginalDatabasePath: path,
					RecordDigest: selected.RecordDigest, SelectedConfiguration: selected, PredecessorConfiguration: prior, ReleaseBinary: tc.pin}}
			cfg.GeneralConfig.GeneralSettings.ChainID = string(chainID)
			cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{Path: identityFile, SHA256: hex.EncodeToString(pin[:]), MaxBytes: 4096}
			runner, err := NewNodeRunner(cfg)
			if tc.wantErr {
				require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
				require.Nil(t, runner)
			} else {
				require.NoError(t, err)
				require.NotNil(t, runner)
			}
			db, err = leveldb.OpenFile(unit, nil)
			require.NoError(t, err)
			defer db.Close()
			retained, err := db.Get([]byte(drwa.DeploymentIdentityRecord), nil)
			require.NoError(t, err)
			require.Equal(t, raw, retained)
			retained, err = db.Get([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), nil)
			require.NoError(t, err)
			require.Equal(t, commitment, retained)
			retainedCapture, err := os.ReadFile(capturePath)
			require.NoError(t, err)
			require.Equal(t, capture, retainedCapture)
		})
	}
}
