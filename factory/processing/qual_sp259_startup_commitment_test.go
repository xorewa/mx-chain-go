package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func sp259CommittedGenesis(t *testing.T) (*processComponentsFactory, *drwa.DeploymentIdentity) {
	t.Helper()
	f, identity, _ := sp259GenesisPreparationFixture(t)
	selected := f.drwaInitialProgrammeStartup.SelectedConfiguration
	selected.Exclusions = []config.HardforkRoundExclusionConfig{{StartRound: 10, EndRound: 20}}
	f.config.HardforkRoundExclusions = append([]config.HardforkRoundExclusionConfig(nil), selected.Exclusions...)
	prepared, err := f.prepareOriginalDRWAGenesis()
	require.NoError(t, err)
	header := &block.MetaBlock{}
	require.NoError(t, f.coreData.InternalMarshalizer().Unmarshal(header, identity.Header()))
	unit, err := f.openFinalizedDRWAGenesis(prepared, header)
	require.NoError(t, err)
	require.Equal(t, identity.Domain(), unit.Domain())
	require.NoError(t, unit.Close())
	f.drwaInitialProgrammeStartup.PredecessorConfiguration = selected.Clone()
	f.drwaInitialProgrammeStartup.SelectedConfiguration.RecordDigest = [32]byte{5}
	f.drwaInitialProgrammeStartup.RecordDigest = [32]byte{5}
	f.drwaInitialProgrammeStartup.Persisted = true
	// This preflight fixture exercises pinned file transport. Full V1 parsing
	// is covered by the original-generation publisher and persisted reader tests.
	capture := []byte("synthetic preflight transport fixture")
	unitPath, err := drwaIdentityPath(f.drwaInitialProgrammeStartup.OriginalDatabasePath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(unitPath, drwaOriginalGenerationProvenanceKey), capture, 0400))
	f.drwaInitialProgrammeCompanion.PersistedProvenancePin = sha256.Sum256(capture)
	f.drwaInitialProgrammeCompanion.OriginalRoleBound = true
	return f, identity
}

func TestQualSP259NativeStartupCommitment(t *testing.T) {
	for _, name := range []string{"healthy", "missing predecessor", "wrong record", "different config", "missing exclusion", "wrong database", "missing identity input", "invalid identity pin", "missing retained commitment", "missing retained identity", "invalid retained identity"} {
		t.Run(name, func(t *testing.T) {
			f, identity := sp259CommittedGenesis(t)
			s := f.drwaInitialProgrammeStartup
			path := s.OriginalDatabasePath
			want := drwa.ErrDeploymentIdentity
			switch name {
			case "missing predecessor":
				s.PredecessorConfiguration = nil
			case "wrong record":
				s.PredecessorConfiguration.RecordDigest = [32]byte{9}
			case "different config":
				s.SelectedConfiguration.RestartConfigDigest = [32]byte{9}
			case "missing exclusion":
				f.config.HardforkRoundExclusions = nil
				s.SelectedConfiguration.Exclusions = nil
				want = nil
			case "wrong database":
				path = filepath.Join(t.TempDir(), "other")
			case "missing identity input":
				f.drwaDeploymentIdentity.Path = filepath.Join(t.TempDir(), "missing")
				want = nil
			case "invalid identity pin":
				f.drwaDeploymentIdentity.SHA256 = "invalid"
			case "missing retained identity":
				dbPath, err := drwaIdentityPath(path)
				require.NoError(t, err)
				db, err := database.NewLevelDB(dbPath, 1, 1, 8, 0)
				require.NoError(t, err)
				require.NoError(t, db.Remove([]byte(drwa.DeploymentIdentityRecord)))
				require.NoError(t, db.Close())
			case "missing retained commitment", "invalid retained identity":
				// A real identity unit that never completed both genesis
				// records or contains an unavailable identity is not admitted.
				f2, id, _ := sp259GenesisPreparationFixture(t)
				path = f2.drwaInitialProgrammeStartup.OriginalDatabasePath
				s.OriginalDatabasePath = path
				f.drwaDeploymentIdentity = f2.drwaDeploymentIdentity
				seed := &drwaIdentityLifecycle{}
				unit, err := seed.open(path, qualA77IdentityParameters(), id, qualA77IdentityFresh(id))
				require.NoError(t, err)
				require.NoError(t, unit.Close())
				if name == "invalid retained identity" {
					dbPath, err := drwaIdentityPath(path)
					require.NoError(t, err)
					db, err := database.NewLevelDB(dbPath, 1, 1, 8, 0)
					require.NoError(t, err)
					require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), []byte("unusable record")))
					require.NoError(t, db.Close())
				}
			}
			err := CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, s, f.drwaInitialProgrammeCompanion, &f.config)
			if name == "healthy" {
				require.NoError(t, err)
				unit, err := f.openConfiguredDRWAIdentity()
				require.NoError(t, err)
				require.Equal(t, identity.Domain(), unit.Domain())
				require.NoError(t, unit.Close())
				require.NoError(t, CheckDRWARestartIdentity(path, f.drwaDeploymentIdentity, s, f.drwaInitialProgrammeCompanion, &f.config))
			} else {
				require.Error(t, err)
				if name == "invalid identity pin" {
					var invalid hex.InvalidByteError
					require.ErrorAs(t, err, &invalid, "restart pin must retain its hex decode cause")
				}
				if name == "missing retained commitment" || name == "missing retained identity" {
					require.ErrorIs(t, err, leveldb.ErrNotFound, "missing persisted identity record must retain its DB cause")
				}
				if want != nil {
					require.ErrorIs(t, err, want)
				}
				require.Nil(t, f.drwaIdentityOwner.unit)
			}
		})
	}
}

func TestQualF2Owner210OriginalNativeStartupHistoryIdentity(t *testing.T) {
	// Actual existing persisted identity/commitment unit; this is only
	// the selected startup continuity prerequisite, not an INITIAL proof.
	f, identity, _ := sp259GenesisPreparationFixture(t)
	require.Nil(t, f.drwaInitialHistoryIdentity())
	startup := f.drwaInitialProgrammeStartup
	f.drwaInitialProgrammeStartup = nil
	require.Nil(t, f.drwaInitialHistoryIdentity(), "no original sealed startup source")
	f.drwaInitialProgrammeStartup = startup
	prepared, err := f.prepareOriginalDRWAGenesis()
	require.NoError(t, err)
	header := &block.MetaBlock{}
	require.NoError(t, f.coreData.InternalMarshalizer().Unmarshal(header, identity.Header()))
	unit, err := f.openFinalizedDRWAGenesis(prepared, header)
	require.NoError(t, err)
	require.Equal(t, identity.Raw(), f.drwaInitialHistoryIdentity().Raw())
	require.NoError(t, unit.Close())
	require.Nil(t, f.drwaInitialHistoryIdentity())

	f, identity = sp259CommittedGenesis(t)
	unit, err = f.openConfiguredDRWAIdentity()
	require.NoError(t, err)
	require.Equal(t, identity.Raw(), f.drwaInitialHistoryIdentity().Raw())
	configDigest := f.drwaInitialProgrammeStartup.SelectedConfiguration.RestartConfigDigest
	f.drwaInitialProgrammeStartup.SelectedConfiguration.RestartConfigDigest = [32]byte{9}
	require.Nil(t, f.drwaInitialHistoryIdentity())
	f.drwaInitialProgrammeStartup.SelectedConfiguration.RestartConfigDigest = configDigest
	actualDB := unit.db
	unit.db = &sp259CommitmentFault{drwaIdentityDB: actualDB, getErr: errors.New("ordinary retained startup read unavailable")}
	require.Nil(t, f.drwaInitialHistoryIdentity())
	unit.db = actualDB
	require.Equal(t, identity.Raw(), f.drwaInitialHistoryIdentity().Raw())
	unit.db = &sp259CommitmentFault{drwaIdentityDB: actualDB, identityGetErr: errors.New("ordinary retained identity read unavailable")}
	require.Nil(t, f.drwaInitialHistoryIdentity())
	unit.db = actualDB
	require.Equal(t, identity.Raw(), f.drwaInitialHistoryIdentity().Raw())
	require.NoError(t, unit.Close())
	require.Nil(t, f.drwaInitialHistoryIdentity())
}

func TestQualSP259CommitmentHistoryControls(t *testing.T) {
	f, identity, _ := sp259GenesisPreparationFixture(t)
	s := f.drwaInitialProgrammeStartup
	require.Nil(t, startupCommitment(nil, identity.Raw(), s.OriginalDatabasePath))
	require.Nil(t, startupCommitment(s.SelectedConfiguration, nil, s.OriginalDatabasePath))
	require.Len(t, startupCommitment(s.SelectedConfiguration, identity.Raw(), s.OriginalDatabasePath), 192)
	require.Error(t, CheckDRWAStartupHistory(nil, &f.config))
	require.Error(t, CheckDRWAStartupHistory(s, nil))
	clone := s.Clone()
	clone.RecordDigest = [32]byte{8}
	require.Error(t, CheckDRWAStartupHistory(clone, &f.config))
	clone = s.Clone()
	clone.PredecessorConfiguration = clone.SelectedConfiguration.Clone()
	require.Error(t, CheckDRWAStartupHistory(clone, &f.config))
	require.NoError(t, CheckDRWAStartupHistory(s, &f.config))
	// The typed release member must be the one decoded from the same
	// selected startup record, including on its supported restart.
	pin := config.DRWAStartupReleaseBinary{Digest: [32]byte{9}, Bytes: 128}
	withRelease := s.Clone()
	withRelease.ReleaseBinary = pin
	require.ErrorIs(t, CheckDRWAStartupHistory(withRelease, &f.config), drwa.ErrDeploymentIdentity)
	withRelease.SelectedConfiguration.ReleaseBinary = pin
	require.NoError(t, CheckDRWAStartupHistory(withRelease, &f.config))
	require.Len(t, startupCommitment(withRelease.SelectedConfiguration, identity.Raw(), s.OriginalDatabasePath), 192)
	// This proves declaration consistency, not earlier executable history.
	withRelease.Persisted = true
	withRelease.PredecessorConfiguration = withRelease.SelectedConfiguration.Clone()
	require.NoError(t, CheckDRWAStartupHistory(withRelease, &f.config))
	withRelease.PredecessorConfiguration.ReleaseBinary = config.DRWAStartupReleaseBinary{}
	require.ErrorIs(t, CheckDRWAStartupHistory(withRelease, &f.config), drwa.ErrDeploymentIdentity)
	require.Error(t, CheckDRWARestartIdentity(s.OriginalDatabasePath, f.drwaDeploymentIdentity, s, f.drwaInitialProgrammeCompanion, &f.config))
	require.Error(t, CheckDRWARestartIdentity(s.OriginalDatabasePath, nil, s, f.drwaInitialProgrammeCompanion, &f.config))
	s.Persisted = true
	s.PredecessorConfiguration = s.SelectedConfiguration.Clone()
	require.ErrorIs(t, CheckDRWARestartIdentity(s.OriginalDatabasePath, f.drwaDeploymentIdentity, s, f.drwaInitialProgrammeCompanion, &f.config), drwa.ErrDeploymentIdentity)
	unitPath, err := drwaIdentityPath(s.OriginalDatabasePath)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(unitPath, 0700))
	require.Error(t, CheckDRWARestartIdentity(s.OriginalDatabasePath, f.drwaDeploymentIdentity, s, f.drwaInitialProgrammeCompanion, &f.config))
}

type sp259CommitmentFault struct {
	drwaIdentityDB
	getErr, putErr error
	identityGetErr error
}

func (d *sp259CommitmentFault) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, []byte(drwa.DeploymentIdentityRecord)) && d.identityGetErr != nil {
		return nil, d.identityGetErr
	}
	if bytes.Equal(key, []byte(drwaStartupCommitmentKey)) && d.getErr != nil {
		return nil, d.getErr
	}
	return d.drwaIdentityDB.Get(key)
}
func (d *sp259CommitmentFault) Put(key, value []byte) error {
	if bytes.Equal(key, []byte(drwaStartupCommitmentKey)) && d.putErr != nil {
		return d.putErr
	}
	return d.drwaIdentityDB.Put(key, value)
}

func TestQualSP259CommitmentNativeDependencyFailures(t *testing.T) {
	failure := errors.New("test fixture: commitment unavailable")
	for _, name := range []string{"genesis read failure", "genesis write failure", "restart read failure", "restart absent commitment", "restart mismatch"} {
		t.Run(name, func(t *testing.T) {
			f, identity, _ := sp259GenesisPreparationFixture(t)
			path, err := drwaIdentityPath(f.drwaInitialProgrammeStartup.OriginalDatabasePath)
			require.NoError(t, err)
			db, err := database.NewLevelDB(path, 1, 1, 8, 0)
			require.NoError(t, err)
			fault := &sp259CommitmentFault{drwaIdentityDB: db}
			expected := startupCommitment(f.drwaInitialProgrammeStartup.SelectedConfiguration, identity.Raw(), f.drwaInitialProgrammeStartup.OriginalDatabasePath)
			mode := qualA77IdentityFresh(identity)
			mode.startupCommitment = expected
			want := failure
			switch name {
			case "genesis read failure":
				fault.getErr = failure
			case "genesis write failure":
				fault.putErr = failure
			default:
				mode.freshGenesis = false
				require.NoError(t, db.Put([]byte(drwa.DeploymentIdentityRecord), identity.Raw()))
				switch name {
				case "restart read failure":
					fault.getErr = failure
				case "restart absent commitment":
					want = storage.ErrKeyNotFound
				case "restart mismatch":
					want = drwa.ErrDeploymentIdentity
					require.NoError(t, db.Put([]byte(drwaStartupCommitmentKey), []byte("unusable record")))
				}
			}
			owner := &drwaIdentityLifecycle{}
			owner.mutex.Lock()
			unit, err := owner.admitLocked(fault, identity, mode)
			owner.mutex.Unlock()
			require.ErrorIs(t, err, want)
			require.Nil(t, unit)
			require.Nil(t, owner.unit)
			require.Error(t, owner.failure)
		})
	}
}

func TestQualSP259NativeStartupFinalAdmissionRefusals(t *testing.T) {
	for _, name := range []string{"missing unit", "invalid path", "missing predecessor", "noncanonical path"} {
		t.Run("restart/"+name, func(t *testing.T) {
			f, _, _ := sp259GenesisPreparationFixture(t)
			if name == "missing predecessor" || name == "noncanonical path" {
				f, _ = sp259CommittedGenesis(t)
				if name == "missing predecessor" {
					f.drwaInitialProgrammeStartup.PredecessorConfiguration = nil
				} else {
					f.coreData.(*qualD18Core).path += string(filepath.Separator) + "."
				}
			} else if name == "invalid path" {
				f.coreData.(*qualD18Core).path = "relative"
			}
			unit, err := f.openConfiguredDRWAIdentity()
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			require.Nil(t, unit)
			require.Nil(t, f.drwaIdentityOwner.unit)
		})
	}
	for _, name := range []string{"missing configuration", "noncanonical path"} {
		t.Run("genesis/"+name, func(t *testing.T) {
			f, identity, _ := sp259GenesisPreparationFixture(t)
			header := &block.MetaBlock{}
			require.NoError(t, f.coreData.InternalMarshalizer().Unmarshal(header, identity.Header()))
			if name == "missing configuration" {
				f.drwaInitialProgrammeStartup.SelectedConfiguration = nil
			} else {
				f.coreData.(*qualD18Core).path += string(filepath.Separator) + "."
				f.drwaInitialProgrammeStartup.OriginalDatabasePath = f.coreData.PathHandler().DatabasePath()
			}
			unit, err := f.openFinalizedDRWAGenesis(identity, header)
			require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
			require.Nil(t, unit)
			require.NoError(t, checkAbsentDRWAIdentity(f.coreData.PathHandler().DatabasePath()))
		})
	}
}

// Only the next, unrelated provider fails; identity admission uses the actual
// co-recorded LevelDB pair written by openFinalizedDRWAGenesis.
type sp259UnavailableEpochProviderCore struct{ *qualD18Core }

func (*sp259UnavailableEpochProviderCore) GenesisTime() time.Time { return time.Unix(100, 0) }
func (*sp259UnavailableEpochProviderCore) EnableEpochsHandler() common.EnableEpochsHandler {
	return &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
}
func (*sp259UnavailableEpochProviderCore) ChainParametersHandler() process.ChainParametersHandler {
	return nil
}

func TestQualSP259CreateRetainsIdentityOnLaterProviderFailure(t *testing.T) {
	f, identity := sp259CommittedGenesis(t)
	f.coreData = &sp259UnavailableEpochProviderCore{f.coreData.(*qualD18Core)}
	f.bootstrapComponents = &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return identity.GenesisEpoch() + 1 }}}
	f.prefConfigs.Preferences.FullArchive = true
	components, err := f.Create()
	require.ErrorIs(t, err, process.ErrNilChainParametersHandler)
	require.Nil(t, components)
	require.Nil(t, f.drwaIdentityOwner.unit)
	require.NoError(t, CheckDRWARestartIdentity(f.drwaInitialProgrammeStartup.OriginalDatabasePath, f.drwaDeploymentIdentity, f.drwaInitialProgrammeStartup, f.drwaInitialProgrammeCompanion, &f.config))
	unit, err := f.openConfiguredDRWAIdentity()
	require.NoError(t, err)
	require.Equal(t, identity.Domain(), unit.Domain())
	require.NoError(t, unit.Close())
}
