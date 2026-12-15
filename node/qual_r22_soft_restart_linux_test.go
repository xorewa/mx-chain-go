//go:build linux

package node

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/node/mock"
	factoryMocks "github.com/multiversx/mx-chain-go/node/mock/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/api"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

const qualR22SyntheticCapture = "synthetic pinned original-generation capture for soft restart preflight"

func qualR22ExecutingPin(t *testing.T) config.DRWAStartupReleaseBinary {
	t.Helper()
	file, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	h := sha256.New()
	n, err := io.Copy(h, file)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	pin := config.DRWAStartupReleaseBinary{Bytes: n}
	copy(pin.Digest[:], h.Sum(nil))
	return pin
}

// Labelled synthetic original acquisition and commitment, not a host grant or
// native deployment. The test starts at the actual runner's grant consumption
// boundary and uses the native backing-directory and LevelDB restart readers.
func qualR22SoftRestartFixture(t *testing.T, release config.DRWAStartupReleaseBinary) (*nodeRunner, func()) {
	t.Helper()
	role := t.TempDir()
	path := filepath.Join(role, "db", "qualification")
	require.NoError(t, os.MkdirAll(path, 0700))
	store, err := readOriginalDirectory(path)
	require.NoError(t, err)
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	chainID := []byte("qualification")
	header, err := marshaller.Marshal(&block.MetaBlock{ChainID: chainID, RootHash: hasher.Compute("synthetic genesis"), RandSeed: []byte{1}})
	require.NoError(t, err)
	genesisHash := hasher.Compute(string(header))
	domain, err := common.ComputeDRWANetworkDomain(chainID, genesisHash, hasher)
	require.NoError(t, err)
	identity, err := marshaller.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID, binary.BigEndian.AppendUint32(nil, 0), header, genesisHash, domain}})
	require.NoError(t, err)
	identityPin := sha256.Sum256(identity)
	identityPath := filepath.Join(role, "identity")
	require.NoError(t, os.WriteFile(identityPath, identity, 0600))
	selected := &config.DRWAStartupConfiguration{
		RecordDigest:        sha256.Sum256([]byte("synthetic original sealed record")),
		MainConfigDigest:    sha256.Sum256([]byte("synthetic original main configuration")),
		RestartConfigDigest: sha256.Sum256([]byte("synthetic restart configuration")),
		ReleaseBinary:       release,
	}
	startup := &config.DRWAInitialProgrammeStartup{
		OriginalDatabasePath: path, RecordDigest: selected.RecordDigest,
		SelectedConfiguration: selected, ReleaseBinary: release,
		Limits: *qualStageALimits(),
	}
	cfg := &config.Configs{
		FlagsConfig:   &config.ContextFlagsConfig{WorkingDir: role, DbDir: role, BootstrapRoundIndex: math.MaxUint64},
		GeneralConfig: &config.Config{}, ImportDbConfig: &config.ImportDbConfig{},
		DRWAInitialProgrammeStartup: startup,
		DRWAInitialProgrammeCompanion: config.DRWAInitialProgrammeCompanion{
			PersistedProvenancePin: sha256.Sum256([]byte(qualR22SyntheticCapture)),
			OriginalRoleBound:      true,
		},
	}
	cfg.GeneralConfig.StoragePruning.NumActivePersisters = 4
	cfg.GeneralConfig.GeneralSettings.ChainID = "qualification"
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = &config.DRWADeploymentIdentityConfig{
		Path: identityPath, SHA256: hex.EncodeToString(identityPin[:]), MaxBytes: 4096,
	}
	cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{Path: "synthetic-original-only"}}
	runner := &nodeRunner{
		configs: cfg, drwaOriginalStartup: startup.Clone(),
		drwaOriginalCompanion:    cfg.DRWAInitialProgrammeCompanion,
		drwaOriginalCapturePin:   cfg.DRWAInitialProgrammeCompanion.PersistedProvenancePin,
		drwaOriginalCaptureBound: true,
		drwaOriginal:             &acquiredDRWAOriginal{path: path, store: store},
	}
	persist := func() {
		t.Helper()
		// Independent six-digest oracle matching the existing durable contract.
		pathDigest, exclusions := sha256.Sum256([]byte(path)), sha256.Sum256(nil)
		commitment := append([]byte{}, selected.RecordDigest[:]...)
		for _, digest := range [][32]byte{selected.MainConfigDigest, selected.RestartConfigDigest, identityPin, pathDigest, exclusions} {
			commitment = append(commitment, digest[:]...)
		}
		db, err := leveldb.OpenFile(filepath.Join(path, drwa.DeploymentIdentityRecord), nil)
		require.NoError(t, err)
		require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), identity, nil))
		require.NoError(t, db.Put([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), commitment, nil))
		require.NoError(t, db.Close())
		capturePath := filepath.Join(path, drwa.DeploymentIdentityRecord, "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
		require.NoError(t, os.WriteFile(capturePath, []byte(qualR22SyntheticCapture), 0600))
	}
	return runner, persist
}

// Exercise the unchanged native shuffle signal/close path, then the actual
// cycle-completion boundary with stub closers. No network is launched.
func qualR22FinishShuffle(t *testing.T, runner *nodeRunner) {
	t.Helper()
	stops := make(chan endProcess.ArgEndProcess, 1)
	stops <- endProcess.ArgEndProcess{Reason: common.ShuffledOut}
	n, err := NewNode()
	require.NoError(t, err)
	var closes atomic.Int32
	closer := &mock.CloserStub{CloseCalled: func() error { closes.Add(1); return nil }}
	http := &api.UpgradeableHttpServerHandlerStub{CloseCalled: closer.Close}
	n.closableComponents = append(n.closableComponents, closer)
	closing := &atomic.Bool{}
	next := waitForSignal(nil, stops, closer, closer, http, n, 0, closing, 0, closer, closer)
	require.Equal(t, nextOperationShouldRestart, next)
	require.True(t, closing.Load())
	require.EqualValues(t, 6, closes.Load())
	stop, err := runner.finishComponentCreationCycle(next)
	require.NoError(t, err)
	require.False(t, stop)
}

func TestQualR22SoftRestartTwoSuccessiveShuffles(t *testing.T) {
	r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
	// Exercise the actual managed loader as well as the runner admission
	// boundary, using a labelled synthetic programme and pinned overlay.
	cfg := qualB15LoadedNodeConfigs(t)
	cfg.GeneralConfig.GeneralSettings.ChainID = r.configs.GeneralConfig.GeneralSettings.ChainID
	cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = r.configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity
	cfg.FlagsConfig, cfg.ImportDbConfig = r.configs.FlagsConfig, r.configs.ImportDbConfig
	cfg.DRWAInitialProgrammeCompanion = r.configs.DRWAInitialProgrammeCompanion
	cfg.GeneralConfig.StoragePruning.NumActivePersisters = 4
	cfg.DRWAInitialProgrammeStartup = r.configs.DRWAInitialProgrammeStartup
	startup := cfg.DRWAInitialProgrammeStartup
	startup.Minimum = config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 1, RegistryProofBytes: 1}
	raw := []byte("DRWAEnforcementEnableEpoch = 3\n")
	overlay := filepath.Join(cfg.FlagsConfig.WorkingDir, "drwa.toml")
	require.NoError(t, os.WriteFile(overlay, raw, 0600))
	cfg.ConfigurationPathsHolder = &config.ConfigurationPathsHolder{DRWA: overlay}
	startup.OverlaySHA256, startup.OverlayMaxBytes = sha256.Sum256(raw), int64(len(raw))
	programme := filepath.Join(cfg.FlagsConfig.WorkingDir, "programme")
	data := qualStageARaw(t)
	require.NoError(t, os.WriteFile(programme, data, 0600))
	cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{Path: programme, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}}
	r.configs, r.drwaOriginalStartup = cfg, startup.Clone()
	components := &factoryMocks.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: blake2b.NewBlake2b()}
	originalConfigs := r.configs
	original := originalConfigs.DRWAInitialProgrammeStartup.Clone()
	require.NoError(t, r.prepareDRWAComponentCycle())
	require.True(t, r.drwaOriginal.used.Load())
	programmes, _, candidate, err := loadManagedInitialProgrammeData(r.configs, components)
	require.NoError(t, err)
	require.Len(t, programmes, 1)
	require.Equal(t, data, programmes[0].Raw())
	require.True(t, candidate.MatchesPinnedOverlay(overlay, startup.OverlaySHA256))
	persist()
	// Later cycles must not open the original programme member again.
	require.NoError(t, os.Remove(programme))
	for i := 0; i < 2; i++ {
		qualR22FinishShuffle(t, r)
		require.NoError(t, r.prepareDRWAComponentCycle())
		got := r.configs.DRWAInitialProgrammeStartup
		expected := original.Clone()
		expected.Persisted = true
		expected.PredecessorConfiguration = original.SelectedConfiguration.Clone()
		require.Equal(t, expected, got)
		require.Empty(t, r.configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs)
		programmes, loaded, candidate, err := loadManagedInitialProgrammeData(r.configs, components)
		require.NoError(t, err)
		require.Empty(t, programmes)
		require.Equal(t, expected, loaded)
		require.True(t, candidate.MatchesPinnedOverlay(overlay, startup.OverlaySHA256))
		require.Equal(t, original, originalConfigs.DRWAInitialProgrammeStartup)
		require.Len(t, originalConfigs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs, 1)
		require.True(t, r.drwaOriginal.used.Load())
		require.False(t, r.drwaOriginal.verifyExecutedRelease(got))
	}
	stop, err := r.finishComponentCreationCycle(nextOperationShouldStop)
	require.NoError(t, err)
	require.True(t, stop)
}

func TestDRWAShuffleContinuationUsesOriginalCapture(t *testing.T) {
	for _, tc := range []struct {
		name              string
		original, current uint32
	}{
		{"metachain to shard", core.MetachainShardId, 0},
		{"shard to shard", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotEqual(t, tc.original, tc.current)
			r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
			r.configs.DRWAInitialProgrammeCompanion.PersistedProvenancePin = [32]byte{}
			r.configs.DRWAInitialProgrammeCompanion.OriginalRoleBound = false
			r.drwaOriginalCompanion = r.configs.DRWAInitialProgrammeCompanion
			require.NoError(t, r.prepareDRWAComponentCycle())
			persist()
			// This in-memory receipt stands for the exact bytes passed to the
			// generation publisher. The runner must not hash the disk file.
			r.drwaOriginalCapturePin = sha256.Sum256([]byte(qualR22SyntheticCapture))
			r.drwaOriginalCaptureRole = tc.original
			r.drwaOriginalCaptureBound = true
			qualR22FinishShuffle(t, r)
			require.Equal(t, r.drwaOriginalCapturePin, r.configs.DRWAInitialProgrammeCompanion.PersistedProvenancePin)
			require.Equal(t, tc.original, r.configs.DRWAInitialProgrammeCompanion.OriginalExecutingRole)
			require.True(t, r.configs.DRWAInitialProgrammeCompanion.OriginalRoleBound)
			require.NoError(t, r.prepareDRWAComponentCycle())
			cold, err := NewNodeRunner(r.configs)
			require.NoError(t, err)
			require.Equal(t, tc.original, cold.configs.DRWAInitialProgrammeCompanion.OriginalExecutingRole)
		})
	}
}

func TestDRWAShuffleContinuationRefusesUnboundOrConflictingCapture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*nodeRunner)
	}{
		{"missing capture", func(r *nodeRunner) {}},
		{"wrong existing pin", func(r *nodeRunner) {
			r.drwaOriginalCaptureBound = true
			r.drwaOriginalCapturePin = sha256.Sum256([]byte("other capture"))
		}},
		{"wrong original role", func(r *nodeRunner) {
			r.drwaOriginalCaptureBound = true
			r.drwaOriginalCapturePin = r.drwaOriginalCompanion.PersistedProvenancePin
			r.drwaOriginalCaptureRole = core.MetachainShardId
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
			require.NoError(t, r.prepareDRWAComponentCycle())
			persist()
			if tc.name == "missing capture" {
				r.drwaOriginalCaptureBound = false
			}
			tc.change(r)
			stop, err := r.finishComponentCreationCycle(nextOperationShouldRestart)
			require.True(t, stop)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			require.Nil(t, r.drwaContinuation)
		})
	}
}

func TestDRWAShuffleContinuationDoesNotPinTamperedDiskRecord(t *testing.T) {
	r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
	r.configs.DRWAInitialProgrammeCompanion.PersistedProvenancePin = [32]byte{}
	r.configs.DRWAInitialProgrammeCompanion.OriginalRoleBound = false
	r.drwaOriginalCompanion = r.configs.DRWAInitialProgrammeCompanion
	require.NoError(t, r.prepareDRWAComponentCycle())
	persist()
	originalPin := r.drwaOriginalCapturePin
	path := filepath.Join(r.drwaOriginalStartup.OriginalDatabasePath, drwa.DeploymentIdentityRecord,
		"DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
	require.NoError(t, os.WriteFile(path, []byte("synthetic tampered provenance"), 0600))
	stop, err := r.finishComponentCreationCycle(nextOperationShouldRestart)
	require.NoError(t, err)
	require.False(t, stop)
	require.Equal(t, originalPin, r.configs.DRWAInitialProgrammeCompanion.PersistedProvenancePin)
	require.ErrorIs(t, r.prepareDRWAComponentCycle(), drwa.ErrDeploymentIdentity)
}

func TestQualR22SoftRestartCarriesNativeHistorySelection(t *testing.T) {
	selection := config.DRWAInitialProgrammeCompanion{
		NativeHistory:          config.DRWANativeHistoryLimits{Bytes: 8 << 20, Entries: 32768},
		PersistedProvenancePin: sha256.Sum256([]byte(qualR22SyntheticCapture)),
		OriginalRoleBound:      true,
	}
	t.Run("shuffle copies the selection and rejects a changed continuation", func(t *testing.T) {
		r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
		r.configs.DRWAInitialProgrammeCompanion = selection
		r.drwaOriginalCompanion = selection
		require.NoError(t, r.prepareDRWAComponentCycle())
		persist()
		qualR22FinishShuffle(t, r)
		require.Equal(t, selection, r.configs.DRWAInitialProgrammeCompanion)
		require.Equal(t, selection, r.drwaContinuationCompanion)
		require.Equal(t, selection, r.drwaOriginalCompanion)
		require.NoError(t, r.prepareDRWAComponentCycle())
		r.configs.DRWAInitialProgrammeCompanion.NativeHistory.Entries--
		require.ErrorIs(t, r.prepareDRWAComponentCycle(), drwa.ErrDeploymentIdentity)
	})
	t.Run("shuffle refuses a changed original selection", func(t *testing.T) {
		r, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
		r.configs.DRWAInitialProgrammeCompanion = selection
		r.drwaOriginalCompanion = selection
		require.NoError(t, r.prepareDRWAComponentCycle())
		persist()
		r.configs.DRWAInitialProgrammeCompanion.NativeHistory.Bytes--
		stop, err := r.finishComponentCreationCycle(nextOperationShouldRestart)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.Nil(t, r.drwaContinuation)
	})
}

func TestQualR22SoftRestartRefusals(t *testing.T) {
	pin := qualR22ExecutingPin(t)
	t.Run("incomplete first cycle", func(t *testing.T) {
		r, _ := qualR22SoftRestartFixture(t, pin)
		stop, err := r.finishComponentCreationCycle(nextOperationShouldRestart)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		require.NoError(t, r.prepareDRWAComponentCycle())
		stop, err = r.finishComponentCreationCycle(nextOperationShouldStop)
		require.True(t, stop)
		require.NoError(t, err)
		require.Nil(t, r.drwaContinuation)
		stop, err = r.executeOneComponentCreationCycle(nil)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	})
	t.Run("premature persisted mode", func(t *testing.T) {
		r, persist := qualR22SoftRestartFixture(t, pin)
		require.NoError(t, r.prepareDRWAComponentCycle())
		persist()
		view := r.drwaOriginalStartup.Clone()
		view.Persisted = true
		view.PredecessorConfiguration = view.SelectedConfiguration.Clone()
		r.configs.DRWAInitialProgrammeStartup = view
		r.configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = nil
		require.NoError(t, validateDRWARestartStore(r.configs))
		stop, err := r.executeOneComponentCreationCycle(nil)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	})
	t.Run("grant cannot be consumed by another cycle", func(t *testing.T) {
		r, _ := qualR22SoftRestartFixture(t, pin)
		require.NoError(t, r.drwaOriginal.consume())
		stop, err := r.executeOneComponentCreationCycle(nil)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	})
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *nodeRunner)
	}{
		{"original mode again", func(t *testing.T, r *nodeRunner) {
			r.configs.DRWAInitialProgrammeStartup = r.drwaOriginalStartup.Clone()
		}},
		{"removed startup", func(t *testing.T, r *nodeRunner) {
			r.configs.DRWAInitialProgrammeStartup = nil
			r.configs.GeneralConfig.GeneralSettings.DRWADeploymentIdentity = nil
		}},
		{"wrong record", func(t *testing.T, r *nodeRunner) { r.configs.DRWAInitialProgrammeStartup.RecordDigest[0] ^= 1 }},
		{"wrong predecessor", func(t *testing.T, r *nodeRunner) {
			r.configs.DRWAInitialProgrammeStartup.PredecessorConfiguration.RecordDigest[0] ^= 1
		}},
		{"wrong configuration", func(t *testing.T, r *nodeRunner) {
			r.configs.DRWAInitialProgrammeStartup.SelectedConfiguration.MainConfigDigest[0] ^= 1
		}},
		{"original input restored", func(t *testing.T, r *nodeRunner) {
			r.configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{Path: "synthetic"}}
		}},
		{"wrong layout", func(t *testing.T, r *nodeRunner) { r.configs.FlagsConfig.DbDir = t.TempDir() }},
		{"wrong identity", func(t *testing.T, r *nodeRunner) {
			db, err := leveldb.OpenFile(filepath.Join(r.drwaOriginal.path, drwa.DeploymentIdentityRecord), nil)
			require.NoError(t, err)
			require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), []byte("different identity"), nil))
			require.NoError(t, db.Close())
		}},
		{"missing commitment", func(t *testing.T, r *nodeRunner) {
			db, err := leveldb.OpenFile(filepath.Join(r.drwaOriginal.path, drwa.DeploymentIdentityRecord), nil)
			require.NoError(t, err)
			require.NoError(t, db.Delete([]byte("DRWA_STARTUP_CONFIG_COMMITMENT_V1"), nil))
			require.NoError(t, db.Close())
		}},
		{"backing directory mismatch", func(t *testing.T, r *nodeRunner) { r.drwaOriginal.store.inode++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, persist := qualR22SoftRestartFixture(t, pin)
			require.NoError(t, r.prepareDRWAComponentCycle())
			persist()
			qualR22FinishShuffle(t, r)
			// Also validate the second continuation; it may not cache success.
			require.NoError(t, r.prepareDRWAComponentCycle())
			qualR22FinishShuffle(t, r)
			tc.change(t, r)
			stop, err := r.executeOneComponentCreationCycle(nil)
			require.True(t, stop)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
		})
	}
	t.Run("executing image mismatch", func(t *testing.T) {
		wrong := pin
		wrong.Bytes++
		r, persist := qualR22SoftRestartFixture(t, wrong)
		require.NoError(t, r.prepareDRWAComponentCycle())
		persist()
		qualR22FinishShuffle(t, r)
		stop, err := r.executeOneComponentCreationCycle(nil)
		require.True(t, stop)
		require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	})
}

// The retained identity and original commitment alone are not sufficient at
// the internal continuation boundary. Both refusal cases use a valid native
// store and the actual preflight, stopping before any component is created.
func TestQualR22SoftRestartRequiresExecutingRelease(t *testing.T) {
	actual := qualR22ExecutingPin(t)
	wrongDigest := actual
	wrongDigest.Digest[0] ^= 1
	for _, tc := range []struct {
		name string
		pin  config.DRWAStartupReleaseBinary
	}{
		{"pinless original record", config.DRWAStartupReleaseBinary{}},
		{"wrong executable digest", wrongDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, persist := qualR22SoftRestartFixture(t, tc.pin)
			// No new pin requirement is imposed on synthetic original
			// consumption. The persisted identity and commitment are valid.
			require.NoError(t, r.prepareDRWAComponentCycle())
			persist()
			qualR22FinishShuffle(t, r)
			cfg := r.configs
			startup := cfg.DRWAInitialProgrammeStartup
			require.True(t, startup.Persisted)
			require.Equal(t, tc.pin, startup.ReleaseBinary)
			require.NoError(t, processComp.CheckDRWARestartIdentity(startup.OriginalDatabasePath,
				cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity, startup, cfg.DRWAInitialProgrammeCompanion, cfg.GeneralConfig))
			require.ErrorIs(t, r.prepareDRWAComponentCycle(), drwa.ErrDeploymentIdentity)
		})
	}
}

func TestQualR22SoftRestartOrdinaryCycles(t *testing.T) {
	cfg := &config.Configs{GeneralConfig: &config.Config{}}
	r, err := NewNodeRunner(cfg)
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		require.NoError(t, r.prepareDRWAComponentCycle())
		qualR22FinishShuffle(t, r)
		require.Same(t, cfg, r.configs)
		require.Nil(t, r.configs.DRWAInitialProgrammeStartup)
		require.Nil(t, r.drwaContinuation)
		require.False(t, r.drwaOriginalCycleStarted.Load())
	}
	stop, err := r.finishComponentCreationCycle(nextOperationShouldStop)
	require.NoError(t, err)
	require.True(t, stop)
}
