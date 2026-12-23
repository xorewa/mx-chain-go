package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// Local deployment identity unit, not a protocol record or recovery authority.
// Fixed-width digests bind the original sealed startup record, its selected
// role configuration, exact exclusions, database path and retained identity.
const drwaStartupCommitmentKey = "DRWA_STARTUP_CONFIG_COMMITMENT_V1"

func validStartupConfiguration(c *config.DRWAStartupConfiguration) bool {
	return c != nil && c.RecordDigest != [32]byte{} && c.MainConfigDigest != [32]byte{} && c.RestartConfigDigest != [32]byte{} &&
		(c.ReleaseBinary == (config.DRWAStartupReleaseBinary{}) || c.ReleaseBinary.Present())
}

func startupCommitment(c *config.DRWAStartupConfiguration, identity []byte, path string) []byte {
	if !validStartupConfiguration(c) || len(identity) == 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil
	}
	identityDigest := sha256.Sum256(identity)
	pathDigest := sha256.Sum256([]byte(path))
	exclusionHash := sha256.New()
	var interval [16]byte
	for _, item := range c.Exclusions {
		binary.BigEndian.PutUint64(interval[:8], item.StartRound)
		binary.BigEndian.PutUint64(interval[8:], item.EndRound)
		_, _ = exclusionHash.Write(interval[:])
	}
	value := make([]byte, 0, 6*sha256.Size)
	value = append(value, c.RecordDigest[:]...)
	value = append(value, c.MainConfigDigest[:]...)
	value = append(value, c.RestartConfigDigest[:]...)
	value = append(value, identityDigest[:]...)
	value = append(value, pathDigest[:]...)
	return append(value, exclusionHash.Sum(nil)...)
}

// CheckDRWAStartupHistory checks the effective loaded configuration against
// the selected pinned input. A persisted restart admits only the original
// package's configuration; a changed deployment needs separate governance.
func CheckDRWAStartupHistory(startup *config.DRWAInitialProgrammeStartup, proposed *config.Config) error {
	if startup == nil || proposed == nil || !validStartupConfiguration(startup.SelectedConfiguration) ||
		proposed.Hardfork.AfterHardFork || proposed.HardforkRecoveryCheckpoint.Enabled ||
		startup.SelectedConfiguration.RecordDigest != startup.RecordDigest ||
		startup.SelectedConfiguration.ReleaseBinary != startup.ReleaseBinary ||
		!slices.Equal(startup.SelectedConfiguration.Exclusions, proposed.HardforkRoundExclusions) {
		return drwa.ErrDeploymentIdentity
	}
	if !startup.Persisted {
		if startup.PredecessorConfiguration != nil {
			return drwa.ErrDeploymentIdentity
		}
		return factoryCore.CheckDRWAExclusionHistory(nil, proposed, factoryCore.DRWAExclusionHistoryOriginalGenesis)
	}
	predecessor := startup.PredecessorConfiguration
	if !validStartupConfiguration(predecessor) || predecessor.ReleaseBinary != startup.ReleaseBinary {
		return drwa.ErrDeploymentIdentity
	}
	prior := &config.Config{HardforkRoundExclusions: predecessor.Exclusions}
	if err := factoryCore.CheckDRWAExclusionHistory(prior, proposed); err != nil {
		return err
	}
	if predecessor.RestartConfigDigest != startup.SelectedConfiguration.RestartConfigDigest {
		return drwa.ErrDeploymentIdentity
	}
	return nil
}

// CheckDRWARestartIdentity is a read-only preflight performed before native
// recovery providers open or modify the database. Both records must already
// exist and correspond to the same sealed deployment. The process factory
// independently repeats the commitment check on its owned native identity DB.
func CheckDRWARestartIdentity(path string, input *config.DRWADeploymentIdentityConfig, startup *config.DRWAInitialProgrammeStartup, companion config.DRWAInitialProgrammeCompanion, proposed *config.Config) (returnErr error) {
	if startup == nil || !startup.Persisted || path != startup.OriginalDatabasePath || input == nil {
		return drwa.ErrDeploymentIdentity
	}
	if err := CheckDRWAStartupHistory(startup, proposed); err != nil {
		return err
	}
	pinBytes, err := hex.DecodeString(input.SHA256)
	if err != nil {
		return errors.Join(drwa.ErrDeploymentIdentity, err)
	}
	if len(pinBytes) != sha256.Size || input.MaxBytes <= 0 {
		return drwa.ErrDeploymentIdentity
	}
	var pin [sha256.Size]byte
	copy(pin[:], pinBytes)
	raw, err := factoryCore.ReadDRWAPinnedStartupInput(input.Path, pin, int64(input.MaxBytes))
	if err != nil {
		return err
	}
	expected := startupCommitment(startup.PredecessorConfiguration, raw, path)
	if expected == nil {
		return drwa.ErrDeploymentIdentity
	}
	unitPath, err := drwaIdentityPath(path)
	if err != nil {
		return err
	}
	stat, err := os.Lstat(unitPath)
	if err != nil {
		return vm.DRWALocalRecordFault("restart identity unit", drwa.ErrDeploymentIdentity, err)
	}
	if !stat.IsDir() {
		return drwa.ErrDeploymentIdentity
	}
	db, err := leveldb.OpenFile(unitPath, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
	if err != nil {
		return err
	}
	defer func() { returnErr = errors.Join(returnErr, db.Close()) }()
	if err = verifyDRWARetainedIdentityRecords(db, raw, expected); err != nil {
		return err
	}
	if companion.PersistedProvenancePin == ([32]byte{}) || !companion.OriginalRoleBound {
		return errDRWAProvenanceMissing
	}
	_, directory, err := openDRWAExistingIdentityDirectory(unitPath)
	if err != nil || directory == nil {
		return errDRWAProvenanceMissing
	}
	defer func() { returnErr = errors.Join(returnErr, directory.close()) }()
	capture, err := directory.openCapture()
	if err != nil {
		return drwaProvenanceReadError(drwaOriginalGenerationProvenanceKey, err)
	}
	defer func() { returnErr = errors.Join(returnErr, capture.close()) }()
	provenance, err := readDRWAProvenanceValue(capture, drwaOriginalGenerationProvenanceKey, drwaOriginalGenerationMaxBytes())
	if err != nil {
		return err
	}
	if sha256.Sum256(provenance) != companion.PersistedProvenancePin {
		return errDRWAProvenanceMismatch
	}
	if err = capture.verifyBinding(); err != nil {
		return drwaProvenanceReadError(drwaOriginalGenerationProvenanceKey, err)
	}
	return nil
}

func verifyDRWARetainedIdentityRecords(db *leveldb.DB, raw, expected []byte) error {
	identity, err := db.Get([]byte(drwa.DeploymentIdentityRecord), nil)
	if err != nil {
		return vm.DRWALocalRecordFault("retained deployment identity", drwa.ErrDeploymentIdentity, err)
	}
	if !bytes.Equal(identity, raw) {
		return drwa.ErrDeploymentIdentity
	}
	retained, err := db.Get([]byte(drwaStartupCommitmentKey), nil)
	if err != nil {
		return vm.DRWALocalRecordFault("retained startup commitment", drwa.ErrDeploymentIdentity, err)
	}
	if !bytes.Equal(retained, expected) {
		return drwa.ErrDeploymentIdentity
	}
	return nil
}
