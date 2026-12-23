package processing

import (
	"bytes"
	"errors"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	chainErrors "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/blockInfoProviders"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// drwaFinalityEvidence reads native headers and header proofs the node already
// holds: the pools first, then the block storage. It decides nothing; the
// import owner accepts an object only by its committed hash.
type drwaFinalityEvidence struct {
	headers                dataRetriever.HeadersPool
	proofs                 dataRetriever.ProofsPool
	storage                dataRetriever.StorageService
	marshaller             marshal.Marshalizer
	hasher                 hashing.Hasher
	retention              *drwaFinalityEvidenceRetention
	nativeHistorySelection config.DRWANativeHistoryLimits
	windowStore            *nativeWindowStore
	windowValidity         uint64
	windowTimeFlags        common.EnableEpochsHandler
	windowMu               sync.Mutex
	windowFrontier         uint64
	settledDeferredSince   uint64
	windowFault            error
	windowRevoked          bool
	nodeType               core.NodeTypeProviderHandler
	saveGate               nativeSaveGate
	statusHandler          core.AppStatusHandler
	stopNode               func(description string)
	parkNativeWindow       func()
	stopRequested          bool
	// initialHistoryDegraded names the INITIAL walks with a persisted OQ-1
	// (B) degraded marker (drwaInitialHistoryAvailability.go). Under windowMu.
	initialHistoryDegraded   map[string]bool
	registryOrigins          func([]byte) (map[string]struct{}, error)
	persistedRegistryOrigins func([]byte) (map[string]struct{}, error)
	registryLastUse          func([]byte) (map[string]struct{}, error)
	persistedRegistryShard   *uint32
	persistedRegistryMu      sync.Mutex
	persistedRegistryProof   *persistedRegistrySnapshot
	persistedRegistrySelect  func() (uint64, []byte, uint64)
	history                  *nativeAcceptedHistory
	// historyAbsence is the construction's reason when it installed no
	// history (nativeHistoryUnbound keeps it as the cause). Nil: none known.
	historyAbsence            error
	holderSuccessData         nativeSelectedHolderSuccessDataReader
	holderSuccessWorkset      drwa.NativeHolderSuccessDataReader
	holderHistoryData         drwa.NativeHolderHistoryDataReader
	holderAuthorityData       drwa.NativeHolderOriginAuthorityReader
	holderCandidateData       drwa.NativeHolderCandidateEncoder
	holderCurrentPromotion    drwa.NativeHolderCurrentPromotionReader
	holderTime                drwaBoundHeaderTimeSource
	executedRelease           func() bool
	initialMetaHistoryData    func(drwa.NativeInitialPlaneBinding) error
	initialActiveProfile      func(*drwa.HeaderTimeContext) ([32]byte, error)
	selectedMeta              *selectedMetaContextHistory
	selectedMetaMu            sync.Mutex
	selectedMetaPending       map[string]selectedMetaContextRecord
	selectedMetaReplayMu      sync.Mutex
	selectedMetaReplay        *selectedMetaReplayCursor
	selectedMetaNeedsResume   bool
	selectedMetaCheckpoints   selectedMetaCheckpointState
	initialNativeCursorMu     sync.Mutex
	initialNativeCursor       *initialNativeHistoryCursor
	initialCompositeMu        sync.Mutex
	initialCompositeActive    bool
	initialCompositeBinding   []byte
	initialCompositeDone      map[uint8]bool
	initialCompositeMetaHash  []byte
	initialCompositeMetaNonce uint64

	initialProfilePermitted func() bool

	registrationApplicationShard *uint32

	// registryOriginsUnknownHeld: a persisted shard withholds native window
	// and registry release while its registry snapshot is unknown. Under
	// windowMu; it bounds the hold's log to one line per episode.
	registryOriginsUnknownHeld bool
}

// Header returns the header with the given hash from the pool or the storage
func (e *drwaFinalityEvidence) Header(shardID uint32, hash []byte) (data.HeaderHandler, error) {
	if e.retention != nil {
		unit := dataRetriever.BlockHeaderUnit
		if shardID == core.MetachainShardId {
			unit = dataRetriever.MetaBlockUnit
		}
		raw, err := e.readRetained(unit, 0, hash)
		if err == nil {
			return process.UnmarshalHeader(shardID, e.marshaller, raw)
		}
		if !errors.Is(err, storage.ErrKeyNotFound) {
			return nil, err
		}
	}
	return process.GetHeader(hash, e.headers, e.storage, e.marshaller, shardID)
}

// RetainedMetaHeader reads exact native bytes from the retention unit or the
// explicitly identified durable DRWA replay archive. A miss is never replaced
// with a pool or ordinary storage result. The archive is the authenticated
// post-pruning source required by full-depth restart.
func (e *drwaFinalityEvidence) RetainedMetaHeader(hash []byte) ([]byte, error) {
	if e == nil || e.retention == nil || check.IfNil(e.hasher) || len(hash) != e.hasher.Size() {
		return nil, drwa.ErrFinalityImport
	}
	e.windowMu.Lock()
	defer e.windowMu.Unlock()
	if e.windowFault != nil {
		// Only DRWA block execution reads retained metachain history. This
		// node cannot execute that block as an undegraded node would.
		e.requestNativeHistoryStop("DRWA block execution needs native history whose continuity is revoked", e.windowFault)
		return nil, e.windowFault
	}
	// Every caller reads a metachain header this node retained for a
	// selected history (an anchor, a checkpoint, a replay link): a miss or a
	// store error is this node's own retained record (node-local, cause
	// kept, so a caller still tells a miss from corrupt bytes).
	raw, err := e.readRetained(dataRetriever.MetaBlockUnit, 0, hash)
	if err == nil {
		return raw, nil
	}
	if !errors.Is(err, storage.ErrKeyNotFound) {
		return nil, vm.DRWALocalRecordFault("retained metachain header", drwa.ErrFinalityImport, err)
	}
	durable, ok := e.storage.(interface {
		HasDRWADurableReplayHistory() bool
	})
	if !ok || !durable.HasDRWADurableReplayHistory() {
		return nil, vm.DRWALocalRecordFault("retained metachain header", drwa.ErrFinalityImport, err)
	}
	raw, err = e.storage.Get(dataRetriever.MetaBlockUnit, hash)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("retained metachain header archive", drwa.ErrFinalityImport, err)
	}
	// F-1: this durable-replay read serves DRWA block execution, so it keeps
	// the uniform journal frame of 095c1e2, not the per-role history budget.
	if verifyErr := e.verifyRetainedWriterRecord(dataRetriever.MetaBlockUnit, core.MetachainShardId, 0, hash, raw); verifyErr != nil {
		return nil, verifyErr
	}
	return bytes.Clone(raw), nil
}

var _ drwa.RetainedMetaHeaderReader = (*drwaFinalityEvidence)(nil)

// Proof returns the header proof with the given header hash from the pool or the storage
func (e *drwaFinalityEvidence) Proof(shardID uint32, hash []byte) (data.HeaderProofHandler, error) {
	if e.retention != nil {
		raw, err := e.readRetained(dataRetriever.ProofsUnit, 0, hash)
		if err == nil {
			proof := &block.HeaderProof{}
			if err = e.marshaller.Unmarshal(proof, raw); err != nil {
				return nil, vm.DRWALocalRecordFault("retained header proof", drwa.ErrFinalityImport, err)
			}
			return proof, nil
		}
		if !errors.Is(err, storage.ErrKeyNotFound) {
			return nil, vm.DRWALocalRecordFault("retained header proof", drwa.ErrFinalityImport, err)
		}
	}
	proof, err := e.proofs.GetProof(shardID, hash)
	if err == nil && !check.IfNil(proof) {
		return proof, nil
	}
	raw, err := e.storage.Get(dataRetriever.ProofsUnit, hash)
	if err != nil {
		return nil, nativeSourceReadFault("header proof", err)
	}
	stored := &block.HeaderProof{}
	err = e.marshaller.Unmarshal(stored, raw)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("stored header proof", drwa.ErrFinalityImport, err)
	}

	return stored, nil
}

// nativeSourceReadFault classes a failed read of this node's native store by
// a FinalityImport Source reader. A store error other than a miss is this
// node's own (node-local, cause kept). A miss is returned unchanged: whether
// the record must be held depends on who chose the hash, so each consumer
// decides (a reference of the executing block is held by every honest node:
// node-local, nativeRecipientOriginal.go recipientMetaChain; block import
// fails the block whatever the class, process/block/drwaFinalityImport.go
// beginDRWAFinalityImport; the ACK observer classes it against its writer
// publication, registrationAckWriterRecordFault).
func nativeSourceReadFault(kind string, err error) error {
	if drwa.NativeHistoryNotHeld(err) {
		return err
	}
	return vm.DRWALocalRecordFault(kind, err)
}

// ExecutionResult opens the exact native writer record in its source epoch.
// The caller compares its complete encoding with the proof-authenticated H.
func (e *drwaFinalityEvidence) ExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	return e.executionResult(hash, epoch, false)
}

// RegistrationAckExecutionResult reads the selected metachain result from
// retention or the physical persister used by its native PutInEpoch writer.
func (e *drwaFinalityEvidence) RegistrationAckExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	return e.executionResult(hash, epoch, true)
}

func (e *drwaFinalityEvidence) executionResult(hash []byte, epoch uint32, physicalEpoch bool) ([]byte, error) {
	if e.retention != nil {
		raw, err := e.readRetained(dataRetriever.ExecutionResultsUnit, epoch, hash)
		if err == nil {
			return raw, nil
		}
		if !errors.Is(err, storage.ErrKeyNotFound) {
			return nil, vm.DRWALocalRecordFault("retained execution result", drwa.ErrFinalityImport, err)
		}
	}
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		// This node's execution-result writer unit is its configuration.
		return nil, vm.DRWAConfigFault("execution result writer unit", err)
	}
	if check.IfNil(storer) {
		return nil, vm.DRWAConfigFault("execution result writer unit", drwa.ErrFinalityImport)
	}
	var raw []byte
	if physicalEpoch {
		native, ok := storer.(interface {
			GetFromEpochWithReadCause([]byte, uint32) ([]byte, error)
		})
		if !ok {
			return nil, vm.DRWAConfigFault("execution result epoch writer", drwa.ErrFinalityImport)
		}
		raw, err = native.GetFromEpochWithReadCause(hash, epoch)
	} else {
		raw, err = storer.GetFromEpoch(hash, epoch)
	}
	if err != nil {
		return nil, nativeSourceReadFault("execution result writer record", err)
	}
	return raw, nil
}

// Both native stores contain exact writer bytes. The separate window does
// not turn a refusal in the ACK or independent retention owner into a miss.
func (e *drwaFinalityEvidence) readRetained(unit dataRetriever.UnitType, epoch uint32, hash []byte) ([]byte, error) {
	raw, err := e.retention.read(unit, epoch, hash)
	if e.windowStore == nil || !errors.Is(err, storage.ErrKeyNotFound) {
		return raw, err
	}
	var exactEpoch *uint32
	if unit == dataRetriever.ExecutionResultsUnit {
		exactEpoch = &epoch
	}
	return e.windowStore.read(unit, hash, exactEpoch)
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
	return e.verifyWriterRecord(unit, shardID, epoch, hash, record, e.retention.recordBound())
}

// nativeRecordBound is the byte bound of one native record (header, proof or
// execution result made by consensus) that the native history keeps. With
// the separate native window (EXT-6) it is that store's own admitted budget
// (nativeHistorySelection.Bytes); its capacity check then applies, a
// confined fault. Only the legacy layout keeps native records in the 8 KiB
// journal frame, and a valid native record can exceed that frame: run d's
// metablock at nonce 501 is 11783 bytes.
func (e *drwaFinalityEvidence) nativeRecordBound() int {
	if e.windowStore != nil {
		return e.windowStore.limits.bytes
	}
	return e.retention.maxBytes
}

func (e *drwaFinalityEvidence) verifyWriterRecord(unit dataRetriever.UnitType, shardID, epoch uint32, hash, record []byte, maxBytes int) error {
	if check.IfNil(e.hasher) || check.IfNil(e.marshaller) || len(hash) != e.hasher.Size() || len(record) == 0 || len(record) > maxBytes {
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

// requireNativeHistoryRecordBound is G-3 (R-6): a selected node history
// budget must hold one native record of the per-type bound and its hash.
func requireNativeHistoryRecordBound(selection config.DRWANativeHistoryLimits, hashSize int) error {
	if selection.Bytes > 0 && selection.Bytes < drwa.NativeRecordStepBytes(hashSize) {
		return vm.DRWAConfigFault("NativeHistory.Bytes below the per-type native record bound")
	}
	return nil
}

// newDRWAFinalityImport creates the owner of the pending/final heads of the
// processing account store. It exists only on a node started on an admitted
// DRWA deployment; every other node gets nil and keeps native block processing.
// No record class is installed here: each class is added by the row that owns
// its protected write, so until then every staging request is refused.
func (pcf *processComponentsFactory) newDRWAFinalityImport(
	accounts state.AccountsAdapter,
	headerValidator process.HeaderConstructionValidator,
	settlementOwner ...process.ForkDetector,
) (process.DRWAFinalityImportHandler, error) {
	if len(settlementOwner) > 1 {
		return nil, drwa.ErrFinalityImport
	}
	if pcf.drwaConfigurationCandidate == nil || pcf.drwaInitialProgrammeStartup == nil {
		return nil, nil
	}
	selectedRootHistoryKey, err := selectSyntheticRootHistoryKey(pcf.drwaConfigurationCandidate)
	if err != nil {
		return nil, err
	}
	var selectedRootLineage drwa.RootLineage
	if len(selectedRootHistoryKey) != 0 {
		inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
		if !classified {
			return nil, drwa.ErrRootEffectivity
		}
		selectedRootLineage = drwa.RootLineage(inputs.RootHistorySelectedLineage)
	}

	exclusions, err := common.NewConfiguredRoundExclusionHandler(&pcf.config)
	if err != nil {
		return nil, err
	}

	var metaLinkEntries uint64
	var metaLinkShards uint32
	var metaLinkSizes common.FieldsSizeChecker
	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	shard := coordinator.SelfId()
	if shard == core.MetachainShardId {
		inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
		if classified {
			metaLinkEntries, err = drwa.MetaLinkWindowEntries(inputs.MaxCertificateValidityMilliseconds, pcf.config.GeneralSettings.ChainParametersByEpoch)
			if err != nil {
				return nil, err
			}
			metaLinkShards = coordinator.NumberOfShards()
			if metaLinkShards == 0 {
				return nil, nodesCoordinator.ErrInvalidNumberOfShards
			}
			metaLinkSizes = pcf.coreData.FieldsSizeChecker()
			if check.IfNil(metaLinkSizes) {
				return nil, chainErrors.ErrNilFieldsSizeChecker
			}
		}
	}
	source := &drwaFinalityEvidence{
		headers:                pcf.data.Datapool().Headers(),
		proofs:                 pcf.data.Datapool().Proofs(),
		storage:                pcf.data.StorageService(),
		marshaller:             pcf.coreData.InternalMarshalizer(),
		hasher:                 pcf.coreData.Hasher(),
		executedRelease:        pcf.verifyOriginalExecutedRelease,
		nativeHistorySelection: pcf.drwaInitialProgrammeCompanion.NativeHistory,
		nodeType:               pcf.coreData.NodeTypeProvider(),
		stopNode:               pcf.drwaNativeHistoryStopper(),
		parkNativeWindow:       parkUntilStop,
	}
	if !check.IfNil(pcf.statusCoreComponents) {
		source.statusHandler = pcf.statusCoreComponents.AppStatusHandler()
	}
	startup := pcf.drwaInitialProgrammeStartup
	_, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
	if err = requireDRWANativeHistorySelection(startup, source.nativeHistorySelection, classified); err != nil {
		return nil, err
	}
	// G-3 (R-6): a node history budget that cannot hold one native record of
	// the per-type bound would make this node unable to read a header every
	// other node accepts: a configuration fault at startup.
	if err = requireNativeHistoryRecordBound(source.nativeHistorySelection, pcf.coreData.Hasher().Size()); err != nil {
		return nil, err
	}
	if err = pcf.buildDRWAEmergencyHead(); err != nil {
		return nil, err
	}
	// Fresh and persisted product creation both authenticate this path before
	// constructing processing owners. Direct synthetic factory fixtures do not
	// have a deployment database path or create a production retention unit.
	if startup.OriginalDatabasePath != "" {
		if pcf.drwaDeploymentIdentity == nil {
			return nil, drwa.ErrFinalityImport
		}
		source.retention, err = OpenDRWAFinalityEvidenceRetention(source.storage, startup.OriginalDatabasePath,
			pcf.drwaDeploymentIdentity.DB, pcf.coreData.Hasher().Size(), startup.Limits, !startup.Persisted)
		if err != nil {
			return nil, err
		}
		// OQ-1 (B): a persisted degraded marker is published at once.
		if err = source.loadInitialHistoryDegraded(); err != nil {
			return nil, err
		}
		if d16qualification.Enabled && !startup.Persisted {
			pcf.drwaQualificationRetention = source.retention
			pcf.observeD16RetentionInstallation(source.storage, source.retention, shard)
		}
		persistedShard := startup.Persisted && shard != core.MetachainShardId
		if persistedShard {
			source.persistedRegistryShard = &shard
		}
		if inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified {
			source.windowValidity = inputs.MaxCertificateValidityMilliseconds
			source.windowTimeFlags = pcf.coreData.EnableEpochsHandler()
			if startup.Persisted {
				// A persisted start reaches here only at a later epoch (Create
				// refuses the genesis epoch, processComponents.go Create; SP2-59
				// stays held). Shard and metachain alike anchor the history on
				// the sealed original-generation record, never on the rootless
				// upstream bootstrap genesis; a refusal aborts startup.
				source.history, err = pcf.newPersistedNativeAcceptedHistory(source, headerValidator)
				if err != nil {
					return nil, err
				}
			} else {
				source.history = newNativeAcceptedHistory(source, pcf.data.Blockchain(), headerValidator,
					pcf.bootstrapComponents.HeaderIntegrityVerifier(), pcf.coreData.Uint64ByteSliceConverter(),
					pcf.drwaInitialHistoryIdentity, shard, []byte(pcf.coreData.ChainID()), startup.Limits.AggregateBytes)
				if source.history != nil {
					source.history.deploymentRead = pcf.drwaInitialHistoryIdentityRead
				} else {
					source.historyAbsence = errNativeHistoryInputsRefused
				}
			}
			if source.history != nil && shard != core.MetachainShardId {
				capBytes := pcf.drwaSelectedMetaStorageCap(source.retention.maxBytes)
				if capBytes > 0 {
					source.selectedMeta = &selectedMetaContextHistory{retention: source.retention, maxBytes: capBytes}
				}
			}
			if source.history != nil && source.nativeHistorySelection.Bytes > 0 {
				// EXT-6: native record walks read within the admitted
				// native-history budget, not the 8 KiB AggregateBytes frame.
				source.history.readBytes = source.nativeHistorySelection.Bytes
			}
			source.history.bindLocalActivation(pcf.drwaConfigurationCandidate)
			if source.history != nil && shard != core.MetachainShardId && len(settlementOwner) == 1 && !check.IfNil(settlementOwner[0]) {
				// The fork detector owns the settled header, whereas the chain's
				// final block tuple identifies its last notarized execution result.
				source.history.registrationSettledHead = settlementOwner[0].GetHighestSettledBlockInfo
				if native, ok := settlementOwner[0].(interface {
					GetHighestSettledBlockInfoWithRevision() (uint64, []byte, uint64)
				}); persistedShard && ok {
					source.persistedRegistrySelect = native.GetHighestSettledBlockInfoWithRevision
				}
			}
		}
		if err = source.installNativeWindow(startup, pcf.drwaDeploymentIdentity.DB.MaxOpenFiles); err != nil {
			return nil, err
		}
		if source.NativeWindowRetention() != nil {
			// Process components drain this owner's block work before storage closes.
			pcf.drwaNativeSaves = source
		}
	}
	// The exact F07 admission owns the experimental1 holder classes.
	// Missing lawful class inputs leave both classes closed, not generic.
	var holderWriter *drwa.HolderNativeWriter
	var holderHistoryRequested bool
	var holderPriorChain data.ChainHandler
	var holderPriorFlags common.EnableEpochsHandler
	var holderPriorDomain func() []byte
	var metaControlPriorChain data.ChainHandler
	var metaControlPriorFlags common.EnableEpochsHandler
	var metaControlInitial *drwa.ArgsMetaControlInitial
	if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified && !check.IfNil(pcf.data) {
		// Every native node generates the authoritative metachain genesis
		// using the same native user trie storage manager. Its accepted
		// root can be independently reopened where actually retained;
		// the configured minimum is a comparison, not a genesis proof.
		metaControlInitial = &drwa.ArgsMetaControlInitial{Minimum: startup.Minimum, ProfileParams: pcf.drwaStartupProfileParams, DomainSource: pcf.drwaDomain, ChainID: []byte(pcf.coreData.ChainID())}
		if shard == core.MetachainShardId {
			metaControlPriorChain = pcf.data.Blockchain()
			metaControlPriorFlags = pcf.coreData.EnableEpochsHandler()
			if startup.Persisted {
				// The metachain INITIAL readers take the accepted genesis
				// from this chain; on a persisted start it is the anchored
				// original genesis of the persisted history owner.
				anchored, anchorErr := persistedGenesisChain(source.history, metaControlPriorChain, pcf.coreData.InternalMarshalizer())
				if anchorErr != nil {
					return nil, anchorErr
				}
				metaControlPriorChain = anchored
			}
		}
	}
	var classes map[string]drwa.FinalityRecordClass
	if shard != core.MetachainShardId && pcf.drwaHolderDecisionAdmission != nil {
		holderWriter, err = drwa.NewHolderNativeWriter(pcf.drwaHolderDecisionAdmission)
		if err != nil {
			return nil, err
		}
		if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified {
			// Install only the approved C01 retained-policy reader. The actual
			// independent D01 evidence owner is not installed in this startup
			// candidate; no enrollment, resources or authority are inferred.
			inventory, _ := any(source).(drwa.NativeHolderHistorySource)
			if err = holderWriter.BindSelectedSyntheticNativeRecordOwners(inventory); err != nil {
				return nil, err
			}
		}
		classes = holderWriter.FinalityClasses()
		if _, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified && !check.IfNil(pcf.data) {
			holderPriorChain = pcf.data.Blockchain()
			holderPriorFlags = pcf.coreData.EnableEpochsHandler()
			holderPriorDomain = pcf.drwaDomain
			if startup.Persisted {
				// The shard INITIAL readers take the own-shard accepted
				// genesis from this chain; on a persisted start it is the
				// anchored original genesis of the persisted history owner.
				anchored, anchorErr := persistedGenesisChain(source.history, holderPriorChain, pcf.coreData.InternalMarshalizer())
				if anchorErr != nil {
					return nil, anchorErr
				}
				holderPriorChain = anchored
			}
		}
	}
	// One explicitly supplied native emergency class may join the same
	// importer. Absence keeps the original registry byte-for-byte unchanged;
	// a detached or previously bound writer cannot become this node's class.
	if selected := pcf.drwaEmergencyHeadOwner; selected != nil {
		if !pcf.isDRWADeployment() || !selected.MatchesNativeFactoryIdentity(accounts,
			pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(),
			pcf.bootstrapComponents.ShardCoordinator(), startup.Limits.RecordBytes) {
			return nil, drwa.ErrEmergencyHead
		}
		attached := make(map[string]drwa.FinalityRecordClass, len(classes)+1)
		for name, class := range classes {
			attached[name] = class
		}
		if attached[drwa.EmergencyHeadKeyPrefix] != nil {
			return nil, drwa.ErrEmergencyHead
		}
		attached[drwa.EmergencyHeadKeyPrefix] = selected
		classes = attached
	}
	var recipientPools dataRetriever.PoolsHolder
	var retentionAccounts state.AccountsAdapter
	if shard != core.MetachainShardId && !check.IfNil(pcf.data) {
		recipientPools = pcf.data.Datapool()
	}
	if shard != core.MetachainShardId && source.retention != nil && source.windowValidity > 0 {
		// EXT-5: the registry retention readers run from the block-commit
		// path; give them their own adapter so the executor's writes to the
		// live adapter cannot trip their read-only guard. They are bound
		// only on a shard with a native window (BindRegistryOriginRetention).
		retentionAccounts, err = drwa.NewRetentionReadAccounts(accounts, drwa.ArgsRetentionReadAccounts{
			Marshaller: pcf.coreData.InternalMarshalizer(), Hasher: pcf.coreData.Hasher(),
			EnableEpochs: pcf.coreData.EnableEpochsHandler(), AddressConverter: pcf.coreData.AddressPubKeyConverter(),
		})
		if err != nil {
			return nil, err
		}
	}
	owner, err := drwa.NewFinalityImport(drwa.ArgsFinalityImport{
		Accounts:                       accounts,
		Marshaller:                     pcf.coreData.InternalMarshalizer(),
		Hasher:                         pcf.coreData.Hasher(),
		SelfShardID:                    shard,
		Source:                         source,
		Validator:                      headerValidator,
		Proofs:                         pcf.drwaHeaderProofVerifier,
		Integrity:                      pcf.bootstrapComponents.HeaderIntegrityVerifier(),
		Exclusions:                     exclusions,
		MaxRecordBytes:                 pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Activation:                     pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
		Classes:                        classes,
		MetaLinkEntries:                metaLinkEntries,
		MetaLinkShards:                 metaLinkShards,
		MetaLinkSizes:                  metaLinkSizes,
		MetaLinkEvidenceBytes:          pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes,
		HolderPriorChain:               holderPriorChain,
		HolderPriorFlags:               holderPriorFlags,
		HolderPriorDomain:              holderPriorDomain,
		MetaControlPriorChain:          metaControlPriorChain,
		MetaControlPriorFlags:          metaControlPriorFlags,
		MetaControlInitial:             metaControlInitial,
		InitialPlaneDeploymentIdentity: pcf.drwaInitialPlaneIdentity,
		RecipientPools:                 recipientPools,
		RecipientEvidenceBytes:         pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes,
		RecipientProofFlags:            pcf.coreData.EnableEpochsHandler(),
		RecipientProofTrieDepth:        pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
		NativeRecordBytes:              source.nativeHistorySelection.Bytes,
		RetentionAccounts:              retentionAccounts,
	})
	if err != nil {
		return nil, err
	}
	if pcf.drwaEmergencyHeadOwner != nil {
		if err = pcf.drwaEmergencyHeadOwner.BindFinalityImport(owner); err != nil {
			return nil, err
		}
	}
	if source.history != nil {
		pcf.bindInitialProfileReader(source, owner.NativeInitialActiveProfileReader(source))
	}
	if owner.SelfShardID() != core.MetachainShardId {
		// Bind the existing F07 predicate to the exact native importer that
		// this constructor returns to the original shard block processor.
		// The exact writer classes remain closed until lawful owners exist.
		if pcf.drwaHolderDecisionAdmission != nil {
			if inputs, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs(); classified {
				// The original writer supplies F07's B3/profile compatibility
				// owner. It requires independently verified first/current facts
				// from its exact registered class; no absent-state default.
				if err = pcf.drwaHolderDecisionAdmission.SetAccount(holderWriter); err != nil {
					return nil, err
				}
				if err = pcf.drwaHolderDecisionAdmission.SetAuthority(holderWriter); err != nil {
					return nil, err
				}
				err = pcf.drwaHolderDecisionAdmission.BindLocalFinalityAndNativeHolderPolicy(owner, holderWriter, inputs.PositiveAmountBytes, inputs.DirectHolderTransferGas)
				if err != nil {
					return nil, err
				}
				if err = pcf.drwaHolderDecisionAdmission.BindNativeCurrentControl(pcf.drwaSetupShard); err != nil {
					return nil, err
				}
				if err = pcf.drwaHolderDecisionAdmission.BindNativeInitialPlane(owner); err != nil {
					return nil, err
				}
				err = owner.BindNativeShardEmergency(pcf.drwaSetupShard)
			} else {
				err = pcf.drwaHolderDecisionAdmission.BindLocalFinality(owner)
			}
			if err != nil {
				return nil, err
			}
		}
		// Independent registration ACK current committed-source owner.
		_, classified := pcf.drwaConfigurationCandidate.SyntheticLifecycleInputs()
		if classified && startup.OriginalDatabasePath != "" {
			if check.IfNil(pcf.state) {
				return nil, drwa.ErrRegistrationAckUnavailable
			}
			finalInfo, finalErr := blockInfoProviders.NewFinalBlockInfo(pcf.data.Blockchain())
			if finalErr != nil {
				return nil, finalErr
			}
			pcf.drwaShardAckSelection, err = drwa.NewRegistrationAckShardSelection(pcf.drwaAdminEffectDestination, owner, pcf.state.AccountsRepository(), finalInfo)
			if err != nil {
				return nil, err
			}
			if filepath.Base(filepath.Dir(filepath.Dir(startup.OriginalDatabasePath))) == "observer"+strconv.FormatUint(uint64(shard), 10) {
				pruning, ok := accounts.(interface {
					BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error)) error
				})
				if !ok {
					return nil, drwa.ErrRegistrationAckUnavailable
				}
				err = pcf.drwaShardAckSelection.BindNativeApplicationRetention(startup.OriginalDatabasePath)
				if errors.Is(err, drwa.ErrRegistrationAckSourceUnpublished) {
					// An ordinary or readiness package: no private source, so
					// this observer binds no application, hold or writer reader
					// and executes and commits exactly as a validator.
					err = nil
				} else if err != nil {
					return nil, err
				} else {
					// Only this original native application owner reads its local
					// execution-result writer when extending an existing hold.
					source.registrationApplicationShard = &shard
					if source.history != nil {
						// The ACK walk's writer records are written after the final
						// tuple naming them is published (shardblock.go CommitBlock).
						source.history.registrationWriterPublished = owner.RegistrationApplicationWriterPublished
					}
					if err = pruning.BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error) {
						return source.registrationAckPruningNodes(shard)
					}); err != nil {
						return nil, err
					}
				}
			}
		}
		if source.history != nil {
			// The same original finality/retention source owns the accepted
			// selected path and detached historical system-trie readers.
			source.holderSuccessWorkset = owner.NativeHolderSuccessData(source)
			source.holderSuccessData = source.bindSelectedHolderSuccessData(source.holderSuccessWorkset)
			source.holderHistoryData = owner.NativeHolderHistoryData(source)
			source.holderAuthorityData = owner.NativeHolderOriginAuthorityData(source)
			source.holderCandidateData = owner.NativeHolderCandidateData(source)
			source.holderCurrentPromotion = owner.NativeHolderCurrentPromotionData(source)
			source.holderTime = pcf.drwaShardHeaderTime.source
			if holderHistoryRequested && !source.holderHistoryReady() {
				return nil, drwa.ErrHolderDecisionAdmission
			}
		}
		if err = owner.BindNativeActiveProfileParams(pcf.drwaShardHeaderTime.source); err != nil {
			return nil, err
		}
		if err = owner.BindNativeInitialCheckpointExtension(pcf.drwaShardHeaderTime.source); err != nil {
			return nil, err
		}
		pcf.drwaHolderNativeWriter = holderWriter
		pcf.drwaFinalityImport = owner
		return owner, nil
	}
	if source.history != nil {
		source.initialMetaHistoryData = owner.NativeInitialMetaHistoryData(source)
	}
	// The original metachain hook supplies the only evaluated-header owner.
	// The active-state supplier remains the original finality source.
	if err = owner.BindNativeActiveProfileParams(pcf.drwaMetaHeaderTime.source); err != nil {
		return nil, err
	}
	if err = owner.BindNativeInitialCheckpointExtension(pcf.drwaMetaHeaderTime.source); err != nil {
		return nil, err
	}
	pcf.drwaFinalityImport = owner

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
		RequireR1Activation:  metaLinkShards != 0,
		MetaLinkShards:       metaLinkShards,
		MetaLinkSizes:        metaLinkSizes,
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
	nativePrices, err := drwa.NewGasScheduleCarrierPricing(pcf.gasSchedule)
	if err != nil {
		return nil, err
	}
	prices, err := pcf.selectedEmergencyPricing(nativePrices)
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
	var bootstrapReadiness *drwaBootstrapReadinessBinding
	if err == nil {
		seal, bootstrapReadiness, err = pcf.installDRWALifecycleSealOrigin(accounts, host, funding)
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
	registrationEffects, err := pcf.newDRWARegistrationEffects(accounts, owner, funding, host)
	if err != nil {
		return nil, err
	}

	registrationDrivers, err := pcf.newDRWARegistrationDrivers(accounts, registrationEffects, readiness, adminEffects)
	if err != nil {
		return nil, err
	}

	// Only the classified real metachain installs the read-only registration
	// ACK selection owner. A synthetic factory without a real repository is
	// not an admitted witness service.
	var ackSelection *drwa.RegistrationAckSelection
	var ackWitness nativeRegistrationSettlementWitness
	if metaLinkEntries != 0 && startup.OriginalDatabasePath != "" {
		if check.IfNil(pcf.state) {
			return nil, drwa.ErrRegistrationAckUnavailable
		}
		finalInfo, finalErr := blockInfoProviders.NewFinalBlockInfo(pcf.data.Blockchain())
		if finalErr != nil {
			return nil, finalErr
		}
		ackSelection, err = drwa.NewRegistrationAckSelection(readiness, owner, pcf.state.AccountsRepository(), finalInfo)
		if err != nil {
			return nil, err
		}
		// The original observer is the sole private service owner. The
		// native node role and actual operator authority are checked again on
		// acquisition, not inferred from this startup path.
		if filepath.Base(filepath.Dir(filepath.Dir(startup.OriginalDatabasePath))) == "observer3" {
			witness, err := drwa.NewRegistrationAckWitnessService(ackSelection, host, startup.OriginalDatabasePath)
			if err != nil {
				return nil, err
			}
			if err = witness.BindNativeRegistrationRetention(startup.Minimum.MaxEverTokens); err != nil {
				return nil, err
			}
			ackWitness = witness
			pcf.drwaRegistrationAckWitness = witness
		}
	}
	rootHistory, err := drwa.NewNativeRootCommittedHistoryForFinality(owner, pcf.drwaMetaHeaderTime.source, selectedRootHistoryKey, selectedRootLineage)
	if err != nil {
		return nil, err
	}
	var rootSource *drwa.RootNativeAuthenticatedSource
	var rootEffectivity drwa.RootEffectivityReader
	if rootHistory.HasNativeSelectedParent() {
		rootSource, err = drwa.NewRootNativeAuthenticatedSourceForFinality(owner, pcf.drwaMetaHeaderTime.source, rootHistory)
		if err != nil {
			return nil, err
		}
		rootEffectivity, err = drwa.NewRootNativeEffectivityReaderForFinality(owner, pcf.drwaMetaHeaderTime.source, rootSource)
		if err != nil {
			return nil, err
		}
	}
	return &drwaMetaFinalityImport{FinalityImport: owner, convergence: host, supplyEvidence: supply, funding: funding,
		adminEffects: adminEffects, lifecycleSeal: seal, burnReadiness: readiness, burnBound: bound, ackSelection: ackSelection, ackWitness: ackWitness,
		registrationEffects: registrationEffects, registrationDrivers: registrationDrivers, openEffects: openEffects, bootstrapReadiness: bootstrapReadiness,
		rootHistory: rootHistory, rootSource: rootSource, rootEffectivity: rootEffectivity}, nil
}

// drwaMetaFinalityImport is the metachain block processor's import owner
// together with the convergence host that reads the block it opens.
// DRWAHolderNativeWriter returns the holder writer bound to the original
// shard finality owner. A nil writer admits no holder route. Callers owning
// the original authenticated native operation may borrow this consumer; no
// VM or transaction route is installed here.
func (pcf *processComponentsFactory) DRWAHolderNativeWriter() *drwa.HolderNativeWriter {
	return pcf.drwaHolderNativeWriter
}

type nativeRegistrationSettlementWitness interface {
	ReconcileRegistrationAckRetention() error
	NotifyNativeRegistrationSettlement()
}

type drwaMetaFinalityImport struct {
	*drwa.FinalityImport
	convergence     *drwa.ConvergenceHost
	rootHistory     *drwa.NativeRootCommittedHistory
	rootSource      *drwa.RootNativeAuthenticatedSource
	rootEffectivity drwa.RootEffectivityReader
	supplyEvidence  *drwa.SupplyEvidenceVerifier
	funding         *drwa.CarrierFunding
	adminEffects    *drwa.AdminEffects
	// openEffects is the node's open-effect accumulator, held by every effect
	// owner of this node.
	openEffects   *drwa.OpenEffects
	lifecycleSeal *drwa.LifecycleSealOrigin
	burnReadiness *drwa.BurnForAllReadiness
	burnBound     *drwa.BurnBoundConvergenceHost
	// Internal read-only source selection only, not a wire or admission entry.
	ackSelection *drwa.RegistrationAckSelection
	ackWitness   nativeRegistrationSettlementWitness
	// registrationEffects is the metachain half of the acknowledged registration.
	registrationEffects *drwa.RegistrationEffectsOwner
	// registrationDrivers runs the driver operations of a registration.
	registrationDrivers *drwa.RegistrationDrivers
	// One source installed on this finality owner's native convergence host.
	bootstrapReadiness *drwaBootstrapReadinessBinding
	// phaseAcknowledgements is the node's presenter of phase acknowledgements
	// (SP2-38); the owner of each further family and phase adds its source.
	phaseAcknowledgements *drwa.PhaseAcknowledgements
	// bootstrapState and activationState are the producers of the two
	// replications (SP2-38), kept so that what the factory gave them can be
	// read: each has the node's retained-record limits from its installation.
	bootstrapState  *drwa.BootstrapStateOrigin
	activationState *drwa.ActivationStateOrigin
}

// ReconcileDRWARegistrationAckRetention is the local native evidence completion
// hook after the actual metachain owner publishes a settled V3 execution result.
// Ordinary nodes and classified nodes without the private service have no work.
func (m *drwaMetaFinalityImport) ReconcileDRWARegistrationAckRetention() error {
	if m == nil || m.ackWitness == nil {
		return nil
	}
	if err := m.ackWitness.ReconcileRegistrationAckRetention(); err != nil {
		return err
	}
	m.ackWitness.NotifyNativeRegistrationSettlement()
	return nil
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
