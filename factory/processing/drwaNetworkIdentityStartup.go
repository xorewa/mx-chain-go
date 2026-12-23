package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/vm"
)

func drwaIdentityReadFault(err error) error {
	return vm.DRWALocalRecordFault("deployment identity input", drwa.ErrDeploymentIdentity, err)
}

func cloneDRWAIdentityConfig(input *config.DRWADeploymentIdentityConfig) *config.DRWADeploymentIdentityConfig {
	if input == nil {
		return nil
	}
	cloned := *input
	return &cloned
}

func (pcf *processComponentsFactory) readConfiguredDRWAIdentity() (*drwa.DeploymentIdentity, error) {
	if pcf.drwaDeploymentIdentity == nil {
		return nil, nil
	}
	input := *pcf.drwaDeploymentIdentity
	if input.MaxBytes <= 0 || input.MaxBytes == math.MaxInt || input.MaxChainIDBytes <= 0 || input.MaxHeaderBytes <= 0 || input.MaxChainIDBytes > input.MaxBytes || input.MaxHeaderBytes > input.MaxBytes || len(input.SHA256) != hex.EncodedLen(sha256.Size) || !filepath.IsAbs(input.Path) || filepath.Clean(input.Path) != input.Path {
		return nil, drwa.ErrDeploymentIdentity
	}
	// The unit path/backend are selected by the retained construction, not DB
	// path/type/shard overrides. Refuse unsupported settings rather than ignore them.
	if input.DB.FilePath != "" || input.DB.Type != "" || input.DB.UseTmpAsFilePath || input.DB.ShardIDProviderType != "" || input.DB.NumShards != 0 {
		return nil, drwa.ErrDeploymentIdentity
	}
	// Refuse symlink/nonregular inputs; hold and compare the actual opened inode.
	for current := input.Path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return nil, drwaIdentityReadFault(err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, drwa.ErrDeploymentIdentity
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	before, err := os.Lstat(input.Path)
	if err != nil {
		return nil, drwaIdentityReadFault(err)
	}
	if !before.Mode().IsRegular() || before.Size() > int64(input.MaxBytes) {
		return nil, drwa.ErrDeploymentIdentity
	}
	file, err := os.Open(input.Path)
	if err != nil {
		return nil, drwaIdentityReadFault(err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, drwaIdentityReadFault(err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, drwa.ErrDeploymentIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(input.MaxBytes)+1))
	if err != nil {
		return nil, drwaIdentityReadFault(err)
	}
	if len(raw) > input.MaxBytes {
		return nil, drwa.ErrDeploymentIdentity
	}
	pin, err := hex.DecodeString(input.SHA256)
	if err != nil {
		return nil, errors.Join(drwa.ErrDeploymentIdentity, err)
	}
	if len(pin) != sha256.Size {
		return nil, drwa.ErrDeploymentIdentity
	}
	if check.IfNil(pcf.coreData) || check.IfNil(pcf.coreData.PathHandler()) {
		return nil, drwa.ErrDeploymentIdentity
	}
	identity, err := drwa.DecodeDeploymentIdentity(raw, pin, []byte(pcf.coreData.ChainID()), pcf.config.EpochStartConfig.GenesisEpoch,
		drwa.DeploymentIdentityBounds{Bytes: input.MaxBytes, ChainIDBytes: input.MaxChainIDBytes, HeaderBytes: input.MaxHeaderBytes}, pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher())
	if err != nil {
		return nil, err
	}
	return identity, nil
}

func (pcf *processComponentsFactory) openConfiguredDRWAIdentity() (*drwaIdentityUnit, error) {
	identity, err := pcf.readConfiguredDRWAIdentity()
	if err != nil || identity == nil {
		return nil, err
	}
	// The persisted-start path requires the existing unit. Only the separately
	// selected original-genesis path may create one.
	unitPath, err := drwaIdentityPath(pcf.coreData.PathHandler().DatabasePath())
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(unitPath)
	if err != nil {
		return nil, drwaIdentityReadFault(err)
	}
	if !info.IsDir() {
		return nil, drwa.ErrDeploymentIdentity
	}
	mode := drwaIdentityMode{}
	if startup := pcf.drwaInitialProgrammeStartup; startup != nil && startup.Persisted {
		if err = CheckDRWAStartupHistory(startup, &pcf.config); err != nil {
			return nil, err
		}
		mode.startupCommitment = startupCommitment(startup.PredecessorConfiguration, identity.Raw(), pcf.coreData.PathHandler().DatabasePath())
		if mode.startupCommitment == nil {
			return nil, drwa.ErrDeploymentIdentity
		}
	}
	unit, err := pcf.drwaIdentityOwner.open(pcf.coreData.PathHandler().DatabasePath(), pcf.drwaDeploymentIdentity.DB, identity, mode)
	if err != nil {
		return nil, err
	}
	if len(mode.startupCommitment) != 0 {
		if err = checkDRWAOutputDirectoryLock(unit.directory); err != nil {
			return nil, errors.Join(err, unit.Close())
		}
	}
	return unit, nil
}

// prepareOriginalDRWAGenesis checks the independently supplied original
// generation input before touching native state. Absence of a store alone
// cannot choose this route.
func (pcf *processComponentsFactory) prepareOriginalDRWAGenesis() (*drwa.DeploymentIdentity, error) {
	startup := pcf.drwaInitialProgrammeStartup
	if startup == nil || startup.OriginalDatabasePath == "" || pcf.config.Hardfork.AfterHardFork ||
		pcf.config.HardforkRecoveryCheckpoint.Enabled || pcf.importDBConfig.IsImportDBMode ||
		check.IfNil(pcf.bootstrapComponents) || check.IfNil(pcf.bootstrapComponents.EpochBootstrapParams()) ||
		pcf.bootstrapComponents.EpochBootstrapParams().Epoch() != pcf.config.EpochStartConfig.GenesisEpoch {
		return nil, drwa.ErrDeploymentIdentity
	}
	if err := drwa.ValidateInitialProgrammeMinimum(startup.Minimum); err != nil {
		return nil, err
	}
	if err := CheckDRWAStartupHistory(startup, &pcf.config); err != nil {
		return nil, err
	}
	identity, err := pcf.readConfiguredDRWAIdentity()
	if err != nil {
		return nil, err
	}
	if identity == nil || pcf.coreData.PathHandler().DatabasePath() != startup.OriginalDatabasePath {
		return nil, drwa.ErrDeploymentIdentity
	}
	if err = validateDRWAIdentityStorage(pcf.drwaDeploymentIdentity.DB, identity); err != nil {
		return nil, err
	}
	if err = checkAbsentDRWAIdentity(startup.OriginalDatabasePath); err != nil {
		if startup.ReleaseBinary.Present() {
			// A fresh restart still refuses established native state. Verify
			// retained records and publisher lock without changing the unit.
			commitment := startupCommitment(startup.SelectedConfiguration, identity.Raw(), startup.OriginalDatabasePath)
			err = errors.Join(err, cleanInterruptedDRWAOutput(startup.OriginalDatabasePath, identity.Raw(), commitment))
		}
		return nil, err
	}
	if check.IfNil(pcf.state) || check.IfNil(pcf.state.AccountsAdapter()) {
		return nil, drwa.ErrDeploymentIdentity
	}
	accounts := pcf.state.AccountsAdapter()
	root, err := accounts.RootHash()
	if err != nil {
		return nil, err
	}
	journalLen := accounts.JournalLen()
	if journalLen != 0 || !common.IsEmptyTrie(root) {
		return nil, drwa.ErrDeploymentIdentity
	}
	if d16qualification.Enabled {
		pcf.d16QualificationTransport.CaptureDiagnostic(func(at d16qualification.ObservationInstant) {
			pcf.observeD16PreGenesis(pcf.d16QualificationTransport.Observe, at, root, uint64(journalLen))
		})
	}
	return identity, nil
}

func checkAbsentDRWAIdentity(databasePath string) error {
	unitPath, err := drwaIdentityPath(databasePath)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(unitPath); !os.IsNotExist(err) {
		return drwa.ErrDeploymentIdentity
	}
	return nil
}

func (pcf *processComponentsFactory) openFinalizedDRWAGenesis(identity *drwa.DeploymentIdentity,
	header data.MetaHeaderHandler) (*drwaIdentityUnit, error) {
	if identity == nil || pcf.drwaInitialProgrammeStartup == nil {
		return nil, drwa.ErrDeploymentIdentity
	}
	path := pcf.drwaInitialProgrammeStartup.OriginalDatabasePath
	if check.IfNil(header) || header.GetShardID() != core.MetachainShardId ||
		header.GetEpoch() != identity.GenesisEpoch() || pcf.coreData.PathHandler().DatabasePath() != path {
		return nil, drwa.ErrDeploymentIdentity
	}
	canonical, err := pcf.coreData.InternalMarshalizer().Marshal(header)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, identity.Header()) {
		return nil, drwa.ErrDeploymentIdentity
	}
	if err = checkAbsentDRWAIdentity(path); err != nil {
		return nil, err
	}
	if err = CheckDRWAStartupHistory(pcf.drwaInitialProgrammeStartup, &pcf.config); err != nil {
		return nil, err
	}
	commitment := startupCommitment(pcf.drwaInitialProgrammeStartup.SelectedConfiguration, identity.Raw(), path)
	if commitment == nil {
		return nil, drwa.ErrDeploymentIdentity
	}
	unit, err := pcf.drwaIdentityOwner.open(path, pcf.drwaDeploymentIdentity.DB, identity, drwaIdentityMode{
		freshGenesis: true, startEpoch: pcf.bootstrapComponents.EpochBootstrapParams().Epoch(),
		genesisEpoch: pcf.config.EpochStartConfig.GenesisEpoch, finalizedMetachainHeader: canonical,
		startupCommitment: commitment,
	})
	if d16qualification.Enabled && err == nil && unit != nil {
		pcf.d16QualificationTransport.CaptureDiagnostic(func(at d16qualification.ObservationInstant) {
			pcf.observeD16CanonicalGenesis(pcf.d16QualificationTransport.Observe, at, identity.GenesisHash(), header.GetRootHash())
		})
	}
	return unit, err
}

// The qualification hooks run at the successful native owner boundaries.
// They publish only complete named scopes, without enumerating identifiers.
// The metachain registry uses its existing narrow typed owner read.
func (pcf *processComponentsFactory) observeD16PreGenesis(emit func(d16qualification.Observation), at d16qualification.ObservationInstant, root []byte, journal uint64) {
	if binding, ok := d16qualification.NativeBinding(pcf.drwaInitialProgrammeStartup, pcf.flagsConfig.WorkingDir); ok {
		o := d16qualification.PreGenesis(binding, at, root, journal)
		if journal == 0 && !check.IfNil(pcf.bootstrapComponents) {
			coordinator := pcf.bootstrapComponents.ShardCoordinator()
			if !check.IfNil(coordinator) {
				originalEmpty := pcf.d16QualificationTransport.OriginalStoreEmptyFor(binding, o.ObservedUnixMS)
				scopes, intents, creation := drwa.D16OriginalAccountInventory(coordinator.SelfId(), root, originalEmpty)
				o.ClassScopes = scopes
				if intents != nil {
					o.Classes.Intents = *intents
				}
				if creation != nil {
					o.Classes.ImmutableCreation = *creation
				}
				o.OriginalOwnership = pcf.d16OriginalOwnership(coordinator.SelfId(), o, originalEmpty)
			}
		}
		if pcf.drwaConfigurationCandidate != nil && !check.IfNil(pcf.coreData) {
			o.EffectiveActivation = pcf.drwaConfigurationCandidate.QualificationEffectiveActivation(
				pcf.coreData.EnableEpochsHandler(), pcf.coreData.EnableRoundsHandler())
			if e := o.EffectiveActivation; e != nil {
				predicate, err := pcf.drwaHeaderTimeEnabledAt()
				if err == nil && predicate != nil {
					observed := predicate(e.EnforcementEpoch, e.SupernovaRound)
					e.HeaderTimeOwnerPredicate = &observed
				}
			}
		}
		emit(o)
	}
}

func (pcf *processComponentsFactory) observeD16CanonicalGenesis(emit func(d16qualification.Observation), at d16qualification.ObservationInstant, hash, root []byte) {
	if binding, ok := d16qualification.NativeBinding(pcf.drwaInitialProgrammeStartup, pcf.flagsConfig.WorkingDir); ok {
		o := d16qualification.CanonicalGenesis(binding, at, hash, root)
		if !check.IfNil(pcf.bootstrapComponents) && !check.IfNil(pcf.state) {
			coordinator := pcf.bootstrapComponents.ShardCoordinator()
			if !check.IfNil(coordinator) && coordinator.SelfId() == core.MetachainShardId {
				accounts := pcf.state.AccountsAdapter()
				o.ClassScopes = drwa.D16CanonicalRegistryInventory(accounts, root)
				if !check.IfNil(pcf.coreData) {
					o.MinimumGenesis = drwa.D16CanonicalMinimumGenesis(accounts, root, pcf.drwaInitialProgrammeStartup.Minimum,
						pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.drwaInitialProgrammeStartup.Limits)
				}
			}
		}
		emit(o)
	}
}
