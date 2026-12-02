package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
)

// drwaFinalityEvidence reads native headers and header proofs the node already
// holds: the pools first, then the block storage. It decides nothing; the
// import owner accepts an object only by its committed hash.
type drwaFinalityEvidence struct {
	headers    dataRetriever.HeadersPool
	proofs     dataRetriever.ProofsPool
	storage    dataRetriever.StorageService
	marshaller marshal.Marshalizer
	hasher     hashing.Hasher
	retention  *drwaFinalityEvidenceRetention
}

// Header returns the header with the given hash from the pool or the storage
func (e *drwaFinalityEvidence) Header(shardID uint32, hash []byte) (data.HeaderHandler, error) {
	if e.retention != nil {
		unit := dataRetriever.BlockHeaderUnit
		if shardID == core.MetachainShardId {
			unit = dataRetriever.MetaBlockUnit
		}
		raw, err := e.retention.read(unit, 0, hash)
		if err == nil {
			return process.UnmarshalHeader(shardID, e.marshaller, raw)
		}
		if !errors.Is(err, storage.ErrKeyNotFound) {
			return nil, err
		}
	}
	return process.GetHeader(hash, e.headers, e.storage, e.marshaller, shardID)
}

// RetainedMetaHeader reads exact native bytes from the retention unit only.
// A miss is not replaced with a pool or ordinary storage result. The ancestry
// component distinguishes an unavailable committed prerequisite from refusal.
func (e *drwaFinalityEvidence) RetainedMetaHeader(hash []byte) ([]byte, error) {
	if e == nil || e.retention == nil {
		return nil, drwa.ErrFinalityImport
	}
	return e.retention.read(dataRetriever.MetaBlockUnit, 0, hash)
}

var _ drwa.RetainedMetaHeaderReader = (*drwaFinalityEvidence)(nil)

// Proof returns the header proof with the given header hash from the pool or the storage
func (e *drwaFinalityEvidence) Proof(shardID uint32, hash []byte) (data.HeaderProofHandler, error) {
	if e.retention != nil {
		raw, err := e.retention.read(dataRetriever.ProofsUnit, 0, hash)
		if err == nil {
			proof := &block.HeaderProof{}
			if err = e.marshaller.Unmarshal(proof, raw); err != nil {
				return nil, err
			}
			return proof, nil
		}
		if !errors.Is(err, storage.ErrKeyNotFound) {
			return nil, err
		}
	}
	proof, err := e.proofs.GetProof(shardID, hash)
	if err == nil && !check.IfNil(proof) {
		return proof, nil
	}
	raw, err := e.storage.Get(dataRetriever.ProofsUnit, hash)
	if err != nil {
		return nil, err
	}
	stored := &block.HeaderProof{}
	err = e.marshaller.Unmarshal(stored, raw)
	if err != nil {
		return nil, err
	}

	return stored, nil
}

// ExecutionResult opens the exact native writer record in its source epoch.
// The caller compares its complete encoding with the proof-authenticated H.
func (e *drwaFinalityEvidence) ExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	if e.retention != nil {
		raw, err := e.retention.read(dataRetriever.ExecutionResultsUnit, epoch, hash)
		if err == nil || !errors.Is(err, storage.ErrKeyNotFound) {
			return raw, err
		}
	}
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		return nil, err
	}
	if check.IfNil(storer) {
		return nil, drwa.ErrFinalityImport
	}
	return storer.GetFromEpoch(hash, epoch)
}

// RetainNativeRecord records the exact native writer output on behalf of
// the identified consumer set before the writer allows eviction.
func (e *drwaFinalityEvidence) RetainNativeRecord(unit dataRetriever.UnitType, shardID, epoch uint32, hash, record []byte, consumers ...[]byte) error {
	if e.retention == nil {
		return drwa.ErrFinalityImport
	}
	if err := e.verifyRetainedWriterRecord(unit, shardID, epoch, hash, record); err != nil {
		return err
	}
	return e.retention.retain(unit, epoch, hash, record, consumers...)
}

// verifyRetainedWriterRecord prevents a writer unit or origin mismatch from
// poisoning the retained copy. The full proof/root and native fee checks
// remain with the consuming finality owner.
func (e *drwaFinalityEvidence) verifyRetainedWriterRecord(unit dataRetriever.UnitType, shardID, epoch uint32, hash, record []byte) error {
	if check.IfNil(e.hasher) || check.IfNil(e.marshaller) || len(hash) != e.hasher.Size() || len(record) == 0 || len(record) > e.retention.maxBytes {
		return drwa.ErrFinalityImport
	}
	switch unit {
	case dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit:
		if (unit == dataRetriever.MetaBlockUnit) != (shardID == core.MetachainShardId) ||
			!bytes.Equal(e.hasher.Compute(string(record)), hash) {
			return drwa.ErrFinalityImport
		}
		header, err := process.UnmarshalHeader(shardID, e.marshaller, record)
		if err != nil {
			return err
		}
		if header.GetShardID() != shardID {
			return drwa.ErrFinalityImport
		}
	case dataRetriever.ProofsUnit:
		proof := &block.HeaderProof{}
		if err := e.marshaller.Unmarshal(proof, record); err != nil {
			return err
		}
		if proof.HeaderShardId != shardID || !bytes.Equal(proof.HeaderHash, hash) {
			return drwa.ErrFinalityImport
		}
	case dataRetriever.ExecutionResultsUnit:
		var result data.BaseExecutionResultHandler
		var err error
		if shardID == core.MetachainShardId {
			result, err = process.UnmarshallMetaExecutionResult(e.marshaller, record)
		} else {
			result, err = process.UnmarshalShardExecutionResult(e.marshaller, record)
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(result.GetHeaderHash(), hash) || result.GetHeaderEpoch() != epoch {
			return drwa.ErrFinalityImport
		}
	default:
		return drwa.ErrFinalityImport
	}
	return nil
}

// ReleaseNativeRecord releases only the supplied irreversible consumer.
func (e *drwaFinalityEvidence) ReleaseNativeRecord(unit dataRetriever.UnitType, hash, consumer []byte) error {
	if e.retention == nil {
		return drwa.ErrFinalityImport
	}
	return e.retention.release(unit, hash, consumer)
}

var _ drwa.FinalityEvidenceRetentionSource = (*drwaFinalityEvidence)(nil)

// IsInterfaceNil returns true if there is no value under the interface
func (e *drwaFinalityEvidence) IsInterfaceNil() bool {
	return e == nil
}

// newDRWAFinalityImport creates the owner of the pending/final heads of the
// processing account store. It exists only on a node started on an admitted
// DRWA deployment; every other node gets nil and keeps native block processing.
// No record class is installed here: each class is added by the row that owns
// its protected write, so until then every staging request is refused.
func (pcf *processComponentsFactory) newDRWAFinalityImport(
	accounts state.AccountsAdapter,
	headerValidator process.HeaderConstructionValidator,
) (process.DRWAFinalityImportHandler, error) {
	if pcf.drwaConfigurationCandidate == nil || pcf.drwaInitialProgrammeStartup == nil {
		return nil, nil
	}

	exclusions, err := common.NewConfiguredRoundExclusionHandler(&pcf.config)
	if err != nil {
		return nil, err
	}

	var metaLinkEntries uint64
	shard := pcf.bootstrapComponents.ShardCoordinator().SelfId()
	if shard == core.MetachainShardId {
		inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
		if classified && inputs.MaxCertificateValidityMilliseconds != 0 {
			metaLinkEntries, err = drwa.MetaLinkWindowEntries(inputs.MaxCertificateValidityMilliseconds, pcf.config.GeneralSettings.ChainParametersByEpoch)
			if err != nil {
				return nil, err
			}
		}
	}
	source := &drwaFinalityEvidence{
		headers:    pcf.data.Datapool().Headers(),
		proofs:     pcf.data.Datapool().Proofs(),
		storage:    pcf.data.StorageService(),
		marshaller: pcf.coreData.InternalMarshalizer(),
		hasher:     pcf.coreData.Hasher(),
	}
	startup := pcf.drwaInitialProgrammeStartup
	// Fresh and persisted product creation both authenticate this path before
	// constructing processing owners. Direct synthetic factory fixtures do not
	// have a deployment database path or create a production retention unit.
	if startup.OriginalDatabasePath != "" {
		if pcf.drwaDeploymentIdentity == nil {
			return nil, drwa.ErrFinalityImport
		}
		source.retention, err = openDRWAFinalityEvidenceRetention(source.storage, startup.OriginalDatabasePath,
			pcf.drwaDeploymentIdentity.DB, pcf.coreData.Hasher().Size(), startup.Limits, !startup.Persisted)
		if err != nil {
			return nil, err
		}
	}
	owner, err := drwa.NewFinalityImport(drwa.ArgsFinalityImport{
		Accounts:        accounts,
		Marshaller:      pcf.coreData.InternalMarshalizer(),
		Hasher:          pcf.coreData.Hasher(),
		SelfShardID:     shard,
		Source:          source,
		Validator:       headerValidator,
		Proofs:          pcf.drwaHeaderProofVerifier,
		Integrity:       pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		Exclusions:      exclusions,
		MaxRecordBytes:  pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Activation:      pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
		MetaLinkEntries: metaLinkEntries,
	})
	if err != nil {
		return nil, err
	}
	pcf.drwaFinalityImport = owner
	if owner.SelfShardID() != core.MetachainShardId {
		return owner, nil
	}

	// The metachain node also owns the production convergence host (Part A
	// E.17). No family owner is installed here: each is added by the row that
	// owns that family's producer, so until then every transition is refused.
	limits := pcf.drwaInitialProgrammeStartup.Limits
	budget, err := pcf.drwaBudgetLimits(accounts)
	if err != nil {
		return nil, err
	}
	host, err := drwa.NewNativeConvergenceHost(drwa.ArgsNativeConvergenceHost{
		Accounts:             accounts,
		Marshaller:           pcf.coreData.InternalMarshalizer(),
		Hasher:               pcf.coreData.Hasher(),
		EnableEpochsHandler:  pcf.coreData.EnableEpochsHandler(),
		MaxTrieLevelInMemory: pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
		Validator:            headerValidator,
		Proofs:               pcf.drwaHeaderProofVerifier,
		Integrity:            pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		Exclusions:           exclusions,
		Block:                owner,
		Limits:               budget,
		RecordBytes:          limits.RecordBytes,
		EvidenceBytes:        limits.AggregateBytes,
		Activation:           pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
	})
	if err != nil {
		return nil, err
	}

	// The cap validator of a requalification reads the origin shard's SupplyState
	// evidence through this verifier (Part A L2673-2686). It has no caller
	// until the row that owns that validator is built.
	supply, err := drwa.NewNativeSupplyEvidenceVerifier(drwa.ArgsNativeSupplyEvidenceVerifier{
		Accounts:             accounts,
		Marshaller:           pcf.coreData.InternalMarshalizer(),
		Hasher:               pcf.coreData.Hasher(),
		EnableEpochsHandler:  pcf.coreData.EnableEpochsHandler(),
		MaxTrieLevelInMemory: pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
		Validator:            headerValidator,
		Proofs:               pcf.drwaHeaderProofVerifier,
		Integrity:            pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		Exclusions:           exclusions,
		Block:                owner,
		RecordBytes:          limits.RecordBytes,
		EvidenceBytes:        limits.AggregateBytes,
		Activation:           pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
	})
	if err != nil {
		return nil, err
	}

	// The metachain node owns the funding of carried effects (Part A 4.7.4,
	// E.18): prices come from the native gas schedule, records are charged to
	// the same retained budget. It has no caller until the rows that own the
	// carriers install it (the registration ingress, P06), and it prices
	// nothing until an admitted schedule carries the entries.
	prices, err := drwa.NewGasScheduleCarrierPricing(pcf.gasSchedule)
	if err != nil {
		return nil, err
	}
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		Block:       owner,
		Prices:      prices,
		Limits:      budget,
		RecordBytes: limits.RecordBytes,
	})
	if err != nil {
		return nil, err
	}

	// The metachain node owns the origin of protected admin effects (Part A
	// 4.5.2, 4.7.1): OpenEffects, their legs, the acknowledgement evidence
	// entry point and the redrive. It has no caller until the rows that own the
	// protected metachain operations install it (registration: SP2-38).
	adminEffects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		Domain:      pcf.drwaDomain,
		Funding:     funding,
		Block:       owner,
		Evidence:    host,
		Limits:      budget,
		RecordBytes: limits.RecordBytes,
		Shards:      pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
	})
	// The metachain node also owns the replication of the setup seal and is
	// the owner of the setup convergence family (Part A L2489-2503,
	// L5466-5470). The two origin owners are built together: a failure of
	// either refuses the node.
	var seal *drwa.LifecycleSealOrigin
	if err == nil {
		seal, err = pcf.installDRWALifecycleSealOrigin(accounts, host, funding)
	}
	if err != nil {
		return nil, err
	}

	// E10 (Part A E.20): the readiness owner of the false global-burn state of
	// every shard, and the convergence host with that readiness bound into the
	// completion of every phase. The registration ingress opens a token's
	// readiness and uses the bound host for its phases (SP2-38).
	readiness, bound, err := pcf.newDRWABurnReadiness(accounts, owner, host, adminEffects, funding)
	if err != nil {
		return nil, err
	}

	// The node's per-token open-effect accumulator (Part A L4426-4438; owner
	// decision 69): one owner over the metachain's store, given to every
	// effect owner constructed here. The admin-effect origin adds and removes
	// its effects in their own journals; a registration creates its token's
	// accumulator (installDRWARegistrationOwners).
	openEffects, err := drwa.NewOpenEffects(drwa.ArgsOpenEffects{Accounts: accounts, Marshaller: pcf.coreData.InternalMarshalizer(),
		Hasher: pcf.coreData.Hasher(), RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes})
	if err != nil {
		return nil, err
	}
	if err = adminEffects.SetOpenEffects(openEffects); err != nil {
		return nil, err
	}

	// The metachain half of the acknowledged registration (SP2-38): the record
	// of what a registration withheld and the acknowledgement of its member.
	registrationEffects, err := pcf.newDRWARegistrationEffects(accounts, owner, funding)
	if err != nil {
		return nil, err
	}

	registrationDrivers, err := pcf.newDRWARegistrationDrivers(accounts, registrationEffects, readiness, adminEffects)
	if err != nil {
		return nil, err
	}

	return &drwaMetaFinalityImport{FinalityImport: owner, convergence: host, supplyEvidence: supply, funding: funding,
		adminEffects: adminEffects, lifecycleSeal: seal, burnReadiness: readiness, burnBound: bound,
		registrationEffects: registrationEffects, registrationDrivers: registrationDrivers, openEffects: openEffects}, nil
}

// drwaMetaFinalityImport is the metachain block processor's import owner
// together with the convergence host that reads the block it opens.
type drwaMetaFinalityImport struct {
	*drwa.FinalityImport
	convergence    *drwa.ConvergenceHost
	supplyEvidence *drwa.SupplyEvidenceVerifier
	funding        *drwa.CarrierFunding
	adminEffects   *drwa.AdminEffects
	// openEffects is the node's open-effect accumulator, held by every effect
	// owner of this node.
	openEffects   *drwa.OpenEffects
	lifecycleSeal *drwa.LifecycleSealOrigin
	burnReadiness *drwa.BurnForAllReadiness
	burnBound     *drwa.BurnBoundConvergenceHost
	// registrationEffects is the metachain half of the acknowledged registration.
	registrationEffects *drwa.RegistrationEffectsOwner
	// registrationDrivers runs the driver operations of a registration.
	registrationDrivers *drwa.RegistrationDrivers
	// phaseAcknowledgements is the node's presenter of phase acknowledgements
	// (SP2-38); the owner of each further family and phase adds its source.
	phaseAcknowledgements *drwa.PhaseAcknowledgements
	// bootstrapState and activationState are the producers of the two
	// replications (SP2-38), kept so that what the factory gave them can be
	// read: each has the node's retained-record limits from its installation.
	bootstrapState  *drwa.BootstrapStateOrigin
	activationState *drwa.ActivationStateOrigin
}

// DRWAPhaseAcknowledgements returns the metachain node's presenter of phase
// acknowledgements, or nil when the node has none.
func (m *drwaMetaFinalityImport) DRWAPhaseAcknowledgements() *drwa.PhaseAcknowledgements {
	return m.phaseAcknowledgements
}

// DRWABurnForAllReadiness returns the metachain node's owner of E10's shard
// readiness.
func (m *drwaMetaFinalityImport) DRWABurnForAllReadiness() *drwa.BurnForAllReadiness {
	return m.burnReadiness
}

// DRWABurnBoundConvergenceHost returns the convergence host with E10's
// readiness bound into phase completion.
func (m *drwaMetaFinalityImport) DRWABurnBoundConvergenceHost() *drwa.BurnBoundConvergenceHost {
	return m.burnBound
}

// DRWAAdminEffects returns the metachain node's origin owner of protected
// admin effects.
func (m *drwaMetaFinalityImport) DRWAAdminEffects() *drwa.AdminEffects { return m.adminEffects }

// DRWAOpenEffects returns the metachain node's open-effect accumulator: the
// one the admin-effect origin and the registrations of this node maintain,
// and the one a quiescence check of the metachain reads.
func (m *drwaMetaFinalityImport) DRWAOpenEffects() *drwa.OpenEffects { return m.openEffects }

// DRWACarrierFunding returns the metachain node's owner of the pricing and
// phase of carried effects.
func (m *drwaMetaFinalityImport) DRWACarrierFunding() *drwa.CarrierFunding { return m.funding }

// DRWASupplyEvidenceVerifier returns the metachain node's verifier of
// closure-bound origin SupplyState evidence.
func (m *drwaMetaFinalityImport) DRWASupplyEvidenceVerifier() *drwa.SupplyEvidenceVerifier {
	return m.supplyEvidence
}

// DRWALifecycleSealOrigin returns the metachain node's owner of the setup
// seal's replication.
func (m *drwaMetaFinalityImport) DRWALifecycleSealOrigin() *drwa.LifecycleSealOrigin {
	return m.lifecycleSeal
}

// DRWAConvergenceHost returns the metachain node's convergence host.
func (m *drwaMetaFinalityImport) DRWAConvergenceHost() *drwa.ConvergenceHost { return m.convergence }

// IsInterfaceNil returns true if there is no value under the interface
func (m *drwaMetaFinalityImport) IsInterfaceNil() bool { return m == nil || m.FinalityImport == nil }
