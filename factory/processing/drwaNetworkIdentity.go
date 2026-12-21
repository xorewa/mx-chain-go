package processing

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// This private surface intentionally has no Remove/Destroy/overwrite method.
// A read-only identity view is not permission to use a DRWA process component.
type drwaIdentityDB interface {
	Get([]byte) ([]byte, error)
	Put([]byte, []byte) error
	Close() error
}

// Only the native startup assembly can derive this mode. Neither an empty DB
// nor a caller-supplied identity is fresh-genesis ownership. Absent-record
// late-epoch/import/checkpoint/hardfork admission remains unsupported.
type drwaIdentityMode struct {
	freshGenesis             bool
	afterHardFork            bool
	startEpoch, genesisEpoch uint32
	finalizedMetachainHeader []byte
	startupCommitment        []byte
}

// One instance belongs to one process-component factory across creation cycles.
// Its process component must Close before the next cycle can open the unit.
// This is store lifecycle ownership, not a native transaction provenance latch.
type drwaIdentityLifecycle struct {
	mutex   sync.Mutex
	unit    *drwaIdentityUnit
	failure error
}

type drwaIdentityUnit struct {
	owner                     *drwaIdentityLifecycle
	db                        drwaIdentityDB
	identity                  *drwa.DeploymentIdentity
	admittedStartupCommitment []byte
	directory                 *drwaIdentityDirectory
	provenance                drwaProvenanceDirectory
	originalOutput            *drwaOriginalOutputRoot
	closed                    bool
}

func drwaIdentityPath(databasePath string) (string, error) {
	if !filepath.IsAbs(databasePath) {
		return "", drwa.ErrDeploymentIdentity
	}
	unit := filepath.Join(databasePath, drwa.DeploymentIdentityRecord)
	// Exact path inspection only; no recursive search or shard template.
	for current := unit; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", drwa.ErrDeploymentIdentity
		}
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return unit, nil
}

func validateDRWAIdentityStorage(parameters config.DBConfig, identity *drwa.DeploymentIdentity) error {
	if identity == nil || parameters.MaxBatchSize != 1 || parameters.BatchDelaySeconds <= 0 || parameters.MaxOpenFiles <= 0 || parameters.BloomFilterBitsPerKey < 0 || parameters.UseTmpAsFilePath {
		return drwa.ErrDeploymentIdentity
	}
	raw := identity.Raw()
	key := []byte(drwa.DeploymentIdentityRecord)
	// Native batch.internalLen is key+value+8 (selected batch.go116); stay in
	// the actual journal/Sync path, not its large-batch transaction alternative.
	if len(raw) == 0 || len(raw) > opt.DefaultWriteBuffer-len(key)-8 {
		return drwa.ErrDeploymentIdentity
	}
	return nil
}

func (o *drwaIdentityLifecycle) open(databasePath string, parameters config.DBConfig,
	identity *drwa.DeploymentIdentity, mode drwaIdentityMode) (*drwaIdentityUnit, error) {
	if o == nil {
		return nil, drwa.ErrDeploymentIdentity
	}
	if err := validateDRWAIdentityStorage(parameters, identity); err != nil {
		return nil, err
	}
	path, err := drwaIdentityPath(databasePath)
	if err != nil {
		return nil, err
	}
	if !o.mutex.TryLock() {
		return nil, drwa.ErrDeploymentIdentity
	}
	defer o.mutex.Unlock()
	if o.unit != nil || o.failure != nil {
		return nil, errors.Join(drwa.ErrDeploymentIdentity, o.failure)
	}
	alias, directory, err := openDRWAIdentityDirectory(path)
	if err != nil {
		return nil, err
	}
	provenance := directory.provenance()
	db, err := database.NewLevelDB(alias, parameters.BatchDelaySeconds, 1, parameters.MaxOpenFiles, parameters.BloomFilterBitsPerKey)
	if err != nil {
		return nil, closeDRWAIdentityDirectory(provenance, err)
	}
	var output *drwaOriginalOutputRoot
	if mode.freshGenesis && len(mode.startupCommitment) != 0 {
		output, err = pinDRWAOriginalOutput(path, provenance)
		if err != nil {
			o.failure = closeDRWAIdentityDirectory(provenance, errors.Join(err, db.Close()))
			return nil, o.failure
		}
	}
	unit, err := o.admitLocked(db, identity, mode)
	if err != nil {
		o.failure = closeDRWAIdentityDirectory(provenance, err)
		return nil, o.failure
	}
	unit.directory = directory
	unit.provenance = provenance
	unit.originalOutput = output
	return unit, nil
}

func closeDRWAIdentityDirectory(directory drwaProvenanceDirectory, err error) error {
	if directory != nil {
		if closeErr := directory.close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return err
}

// Caller owns the single lifecycle mutex. This routine also defines failure
// semantics for the existing native store; tests may isolate those semantics
// with labelled storage fixtures, never an authentication provider.
func (o *drwaIdentityLifecycle) admitLocked(db drwaIdentityDB, identity *drwa.DeploymentIdentity,
	mode drwaIdentityMode) (*drwaIdentityUnit, error) {
	raw := identity.Raw()
	key := []byte(drwa.DeploymentIdentityRecord)
	value, err := db.Get(key)
	if err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
		closeErr := db.Close()
		o.failure = errors.Join(err, closeErr)
		return nil, o.failure
	}
	if commitmentErr := verifyRetainedStartupCommitment(db, mode, err == nil); commitmentErr != nil {
		o.failure = errors.Join(commitmentErr, db.Close())
		return nil, o.failure
	}
	if err == nil {
		if !bytes.Equal(value, raw) {
			closeErr := db.Close()
			o.failure = errors.Join(drwa.ErrDeploymentIdentity, closeErr)
			return nil, o.failure
		}
	} else {
		if !mode.freshGenesis || mode.afterHardFork || mode.startEpoch != mode.genesisEpoch || mode.genesisEpoch != identity.GenesisEpoch() || !bytes.Equal(mode.finalizedMetachainHeader, identity.Header()) {
			closeErr := db.Close()
			o.failure = errors.Join(drwa.ErrDeploymentIdentity, closeErr)
			return nil, o.failure
		}
		// A returned error is NOT a storage non-event: pending bytes may persist
		// via native timer/Close. Never expose a view or destroy that valid record.
		if putErr := db.Put(key, raw); putErr != nil {
			closeErr := db.Close()
			o.failure = errors.Join(putErr, closeErr)
			return nil, o.failure
		}
		if len(mode.startupCommitment) != 0 {
			if putErr := db.Put([]byte(drwaStartupCommitmentKey), mode.startupCommitment); putErr != nil {
				// A partially recorded identity can never admit a restart.
				o.failure = errors.Join(putErr, db.Close())
				return nil, o.failure
			}
		}
	}
	unit := &drwaIdentityUnit{owner: o, db: db, identity: identity, admittedStartupCommitment: bytes.Clone(mode.startupCommitment)}
	o.unit = unit
	return unit, nil
}

func verifyRetainedStartupCommitment(db drwaIdentityDB, mode drwaIdentityMode, identityExists bool) error {
	if len(mode.startupCommitment) == 0 {
		return nil
	}
	retained, err := db.Get([]byte(drwaStartupCommitmentKey))
	if mode.freshGenesis {
		if identityExists || !errors.Is(err, storage.ErrKeyNotFound) {
			return errors.Join(drwa.ErrDeploymentIdentity, err)
		}
		return nil
	}
	if !identityExists || err != nil || !bytes.Equal(retained, mode.startupCommitment) {
		return errors.Join(drwa.ErrDeploymentIdentity, err)
	}
	return nil
}

// Domain never exposes mutable buffers or a view after closure/failure.
func (u *drwaIdentityUnit) Domain() []byte {
	if u == nil || u.owner == nil {
		return nil
	}
	o := u.owner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if o.unit != u || o.failure != nil || u.closed {
		return nil
	}
	return u.identity.Domain()
}

// drwaInitialPlaneIdentity returns only the live, originally admitted
// deployment binding. Its private data have defensive read-only accessors;
// this is not current plane or historical applicability evidence.
func (pcf *processComponentsFactory) drwaInitialPlaneIdentity() *drwa.DeploymentIdentity {
	o := &pcf.drwaIdentityOwner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if o.unit == nil || o.failure != nil || o.unit.closed {
		return nil
	}
	return o.unit.identity
}

// drwaInitialHistoryIdentity rechecks the actual existing native identity
// unit and its original sealed startup commitment. Restart's authenticated
// predecessor is the original package, never its new restart-record digest.
// This establishes selected deployment/configuration continuity only; it is
// not an execution-history, per-shard plane or executable attestation.
func (pcf *processComponentsFactory) drwaInitialHistoryIdentity() *drwa.DeploymentIdentity {
	identity, _ := pcf.drwaInitialHistoryIdentityRead()
	return identity
}

// drwaInitialHistoryIdentityRead is drwaInitialHistoryIdentity with the
// class of a failed read of this node's own identity unit: a store error, a
// closed or failed unit, or a stored record that no longer matches is this
// node's own record fault (node-local, cause kept), never a fact of the
// chain. Nil and no error: this construction has no identity owner to read.
func (pcf *processComponentsFactory) drwaInitialHistoryIdentityRead() (*drwa.DeploymentIdentity, error) {
	if pcf == nil || pcf.drwaInitialProgrammeStartup == nil || check.IfNil(pcf.coreData) ||
		check.IfNil(pcf.coreData.PathHandler()) {
		return nil, nil
	}
	startup := pcf.drwaInitialProgrammeStartup
	if startup.OriginalDatabasePath != pcf.coreData.PathHandler().DatabasePath() ||
		CheckDRWAStartupHistory(startup, &pcf.config) != nil {
		return nil, nil
	}
	selected := startup.SelectedConfiguration
	if startup.Persisted {
		selected = startup.PredecessorConfiguration
	}
	o := &pcf.drwaIdentityOwner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	unit := o.unit
	if unit == nil {
		return nil, nil
	}
	if o.failure != nil || unit.closed || unit.identity == nil || unit.db == nil {
		return nil, vm.DRWALocalRecordFault("deployment identity unit", drwa.ErrDeploymentIdentity, o.failure)
	}
	raw := unit.identity.Raw()
	expected := startupCommitment(selected, raw, startup.OriginalDatabasePath)
	if expected == nil {
		return nil, nil
	}
	stored, err := unit.db.Get([]byte(drwa.DeploymentIdentityRecord))
	if err != nil {
		return nil, vm.DRWALocalRecordFault("deployment identity record", drwa.ErrDeploymentIdentity, err)
	}
	if !bytes.Equal(stored, raw) {
		return nil, vm.DRWALocalRecordFault("deployment identity record", drwa.ErrDeploymentIdentity)
	}
	stored, err = unit.db.Get([]byte(drwaStartupCommitmentKey))
	if err != nil {
		return nil, vm.DRWALocalRecordFault("deployment startup commitment", drwa.ErrDeploymentIdentity, err)
	}
	if !bytes.Equal(stored, expected) {
		return nil, vm.DRWALocalRecordFault("deployment startup commitment", drwa.ErrDeploymentIdentity)
	}
	return unit.identity, nil
}

func (u *drwaIdentityUnit) Close() error {
	if u == nil || u.owner == nil {
		return nil
	}
	o := u.owner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if u.closed {
		return o.failure
	}
	// Invalidate the view before closing. A slow/failed close cannot be followed
	// by a second opener; open uses TryLock and the owner retains the failure.
	u.closed = true
	err := closeDRWAIdentityDirectory(u.provenance, u.db.Close())
	if err != nil {
		o.failure = err
		return err
	}
	o.unit = nil
	return nil
}
