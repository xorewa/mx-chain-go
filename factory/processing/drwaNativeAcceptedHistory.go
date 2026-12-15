package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/vm"
)

// nativeAcceptedHistory owns only the independent original genesis and
// selected native header path prerequisites. It does not own any plane or
// holder head, admitted certificate, or currentness assertion. In particular
// a successful path never proves the absence of a prior head mutation.
type nativeAcceptedHistory struct {
	chain           nativeAcceptedHistoryChain
	validator       process.HeaderConstructionValidator
	integrity       process.HeaderIntegrityVerifier
	nonce           typeConverters.Uint64ByteSliceConverter
	deployment      func() *drwa.DeploymentIdentity
	shard           uint32
	chainID         []byte
	genesis         []byte
	genesisHash     []byte
	genesisNonce    uint64
	persisted       bool
	maxBytes        int
	localActivation func(uint32, uint64) (bool, error)

	registrationSettledHead func() (uint64, []byte)
}

type nativeAcceptedHistoryChain interface {
	data.ChainHandler
	GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte)
}

// Called by the original factory after native prepareGenesisBlock. The
// ephemeral exact genesis read is not a new record or persisted marker.
func newNativeAcceptedHistory(source *drwaFinalityEvidence, chain data.ChainHandler,
	validator process.HeaderConstructionValidator, integrity process.HeaderIntegrityVerifier,
	nonce typeConverters.Uint64ByteSliceConverter, deployment func() *drwa.DeploymentIdentity,
	shard uint32, chainID []byte, maxBytes int) *nativeAcceptedHistory {
	native, ok := chain.(nativeAcceptedHistoryChain)
	if !ok || check.IfNil(chain) || check.IfNil(validator) || check.IfNil(integrity) || check.IfNil(nonce) ||
		deployment == nil || source == nil || check.IfNil(source.marshaller) || check.IfNil(source.hasher) ||
		check.IfNil(source.storage) || len(chainID) == 0 || maxBytes <= 0 {
		return nil
	}
	header := native.GetGenesisHeader()
	hash := bytes.Clone(native.GetGenesisHeaderHash())
	if check.IfNil(header) || header.GetShardID() != shard || len(hash) != source.hasher.Size() ||
		len(header.GetRootHash()) != source.hasher.Size() {
		return nil
	}
	raw, err := source.marshaller.Marshal(header)
	if err != nil || len(raw) == 0 || len(raw) > maxBytes || !bytes.Equal(source.hasher.Compute(string(raw)), hash) {
		return nil
	}
	return &nativeAcceptedHistory{chain: native, validator: validator, integrity: integrity, nonce: nonce,
		deployment: deployment, shard: shard, chainID: bytes.Clone(chainID), genesis: bytes.Clone(raw),
		genesisHash: hash, genesisNonce: header.GetNonce(), maxBytes: maxBytes}
}

// The native readers share the same authenticated data and limits. Only
// the D01 walk selects execution-error classification here. S05's raw
// readers and existing refusal-only callers keep their own contracts.
type selectedHistoryFaultMode uint8

const (
	selectedHistoryRefusal selectedHistoryFaultMode = iota
	selectedHistoryRaw
	selectedHistoryD01
	selectedHistoryInitial
)

func nativeSelectedHistoryExecutionFailure(err error) bool {
	return errors.Is(err, vm.ErrDRWAExecution) || errors.Is(err, vm.ErrDRWAValidatorSetUnavailable)
}

func (mode selectedHistoryFaultMode) executionError(err error) error {
	switch mode {
	case selectedHistoryRefusal, selectedHistoryInitial:
		return drwa.ErrFinalityImport
	case selectedHistoryRaw:
		return err
	}
	if nativeSelectedHistoryExecutionFailure(err) {
		return err
	}
	return errors.Join(vm.ErrDRWAExecution, err)
}

func (mode selectedHistoryFaultMode) storageError(err error) error {
	if mode == selectedHistoryD01 && !nativeSelectedHistoryExecutionFailure(err) &&
		!errors.Is(err, dataRetriever.ErrNoSuchStorageUnit) && !errors.Is(err, dataRetriever.ErrStorerNotFound) {
		// The selected-to-genesis walk does not establish O163 retention
		// for every item. Unavailability alone is still a refusal.
		if errors.Is(err, storage.ErrKeyNotFound) || errors.Is(err, storage.ErrPersisterNotFoundForEpoch) ||
			storage.IsNotFoundInStorageErr(err) {
			return drwa.ErrFinalityImport
		}
	}
	return mode.executionError(err)
}

func (mode selectedHistoryFaultMode) decodeError(err error) error {
	if mode == selectedHistoryD01 && !nativeSelectedHistoryExecutionFailure(err) {
		return errors.Join(drwa.ErrFinalityImport, err)
	}
	return mode.executionError(err)
}

func (mode selectedHistoryFaultMode) linkError(err error) error {
	if mode == selectedHistoryD01 && !nativeSelectedHistoryExecutionFailure(err) &&
		(errors.Is(err, process.ErrNilBlockHeader) ||
			errors.Is(err, process.ErrLowerRoundInBlock) ||
			errors.Is(err, process.ErrWrongNonceInBlock) ||
			errors.Is(err, process.ErrBlockHashDoesNotMatch) ||
			errors.Is(err, process.ErrRandSeedDoesNotMatch)) {
		return drwa.ErrFinalityImport
	}
	return mode.executionError(err)
}

// canonicalStoredHeader reads an actual native storage/index pair by the
// exact selected hash. A pooled header or an unrelated retained LEG does
// not supply this independent canonical-history observation.
func (e *drwaFinalityEvidence) canonicalStoredHeader(h *nativeAcceptedHistory, hash []byte, remaining *int) (data.HeaderHandler, error) {
	return e.readCanonicalStoredHeader(h, hash, remaining, selectedHistoryRefusal)
}

// The S05 historical reader must distinguish a native storage/codec fault
// from authenticated mismatches or its admitted evidence bound.
func (e *drwaFinalityEvidence) canonicalStoredHeaderPreservingErrors(h *nativeAcceptedHistory, hash []byte, remaining *int) (data.HeaderHandler, error) {
	return e.readCanonicalStoredHeader(h, hash, remaining, selectedHistoryRaw)
}

func (e *drwaFinalityEvidence) readCanonicalStoredHeader(h *nativeAcceptedHistory, hash []byte, remaining *int, faults selectedHistoryFaultMode) (data.HeaderHandler, error) {
	if len(hash) != e.hasher.Size() || *remaining <= len(hash) {
		return nil, drwa.ErrFinalityImport
	}
	raw, err := e.storage.Get(dataRetriever.GetHeadersDataUnit(h.shard), bytes.Clone(hash))
	if err != nil {
		return nil, faults.storageError(err)
	}
	if len(raw) == 0 || len(raw) > *remaining-len(hash) ||
		!bytes.Equal(e.hasher.Compute(string(raw)), hash) {
		return nil, drwa.ErrFinalityImport
	}
	header, err := process.UnmarshalHeader(h.shard, e.marshaller, raw)
	if err != nil {
		return nil, faults.decodeError(err)
	}
	if check.IfNil(header) || header.GetShardID() != h.shard {
		return nil, drwa.ErrFinalityImport
	}
	encoded, err := e.marshaller.Marshal(header)
	if err != nil {
		return nil, faults.executionError(err)
	}
	if !bytes.Equal(encoded, raw) {
		return nil, drwa.ErrFinalityImport
	}
	indexed, err := e.storage.Get(dataRetriever.GetHdrNonceHashDataUnit(h.shard), h.nonce.ToByteSlice(header.GetNonce()))
	if err != nil {
		return nil, faults.storageError(err)
	}
	if !bytes.Equal(indexed, hash) {
		return nil, drwa.ErrFinalityImport
	}
	*remaining -= len(raw) + len(hash)
	return header, nil
}

// acceptedNativeGenesis compares the original local native genesis to the
// current chain, native stored genesis, and the separately admitted network
// identity. A shard genesis is not a proof of its own INITIAL applicability.
func (e *drwaFinalityEvidence) acceptedNativeGenesis(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding) error {
	if err := e.acceptedNativeGenesisPreservingErrors(h, binding); err != nil {
		return drwa.ErrFinalityImport
	}
	return nil
}

func (e *drwaFinalityEvidence) acceptedNativeGenesisPreservingErrors(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding) error {
	identity := h.deployment()
	if identity == nil || !bytes.Equal(identity.Domain(), binding.Domain) ||
		!bytes.Equal(identity.GenesisHash(), binding.GenesisHash) {
		return drwa.ErrFinalityImport
	}
	domain, err := common.ComputeDRWANetworkDomain(h.chainID, binding.GenesisHash, e.hasher)
	if err != nil || !bytes.Equal(domain, binding.Domain) {
		return drwa.ErrFinalityImport
	}
	meta := &block.MetaBlock{}
	metaRaw := identity.Header()
	if err := e.marshaller.Unmarshal(meta, metaRaw); err != nil {
		return err
	}
	if meta.GetEpoch() != identity.GenesisEpoch() || !bytes.Equal(meta.GetRootHash(), binding.GenesisRoot) ||
		!bytes.Equal(e.hasher.Compute(string(metaRaw)), binding.GenesisHash) {
		return drwa.ErrFinalityImport
	}
	if h.shard == core.MetachainShardId && (!bytes.Equal(h.genesis, metaRaw) ||
		!bytes.Equal(h.genesisHash, binding.GenesisHash)) {
		return drwa.ErrFinalityImport
	}
	if h.persisted {
		return e.RegistrySettlementReady()
	}
	genesis := h.chain.GetGenesisHeader()
	if check.IfNil(genesis) || genesis.GetShardID() != h.shard || genesis.GetEpoch() != identity.GenesisEpoch() ||
		!bytes.Equal(h.chain.GetGenesisHeaderHash(), h.genesisHash) {
		return drwa.ErrFinalityImport
	}
	raw, err := e.marshaller.Marshal(genesis)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, h.genesis) {
		return drwa.ErrFinalityImport
	}
	return nil
}

// selectedNativeHistoryParent binds the actual native executed predecessor
// and its current execution-result root, independently of a caller-selected
// storage root or a stale account observation.
func (e *drwaFinalityEvidence) selectedNativeHistoryParent(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding) (data.HeaderHandler, int, error) {
	return e.readSelectedNativeHistoryParent(h, binding, selectedHistoryRefusal)
}

func (e *drwaFinalityEvidence) readSelectedNativeHistoryParent(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding, faults selectedHistoryFaultMode) (data.HeaderHandler, int, error) {
	prior, hash, root := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(prior) || !prior.IsHeaderV3() || prior.GetShardID() != h.shard ||
		!bytes.Equal(hash, binding.Predecessor) || !bytes.Equal(root, binding.Root) {
		return nil, 0, drwa.ErrFinalityImport
	}
	digest, err := core.CalculateHash(e.marshaller, e.hasher, prior)
	if err != nil {
		return nil, 0, faults.executionError(err)
	}
	if !bytes.Equal(digest, hash) {
		return nil, 0, drwa.ErrFinalityImport
	}
	result := h.chain.GetLastExecutionResult()
	if check.IfNil(result) || result.GetHeaderNonce() != prior.GetNonce() ||
		result.GetHeaderEpoch() != prior.GetEpoch() || result.GetHeaderRound() != prior.GetRound() ||
		!bytes.Equal(result.GetHeaderHash(), hash) || !bytes.Equal(result.GetRootHash(), root) {
		return nil, 0, drwa.ErrFinalityImport
	}
	// Compare the exact native writer record, not a separately supplied
	// root or a registration-retention entry. Ordinary unavailable or
	// pruned native storage leaves the history unavailable.
	size, err := e.readSelectedNativeResult(hash, prior.GetEpoch(), result, h.maxBytes, faults)
	if err != nil {
		return nil, 0, err
	}
	return prior, size, nil
}

// selectedNativeOriginResult compares the exact native committed carrying
// result to its independently persisted writer bytes and the actual selected
// origin header. A selected header alone is not its committed execution root;
// neither this local fact nor the root is an S/H/M/B or holder authority proof.
func (e *drwaFinalityEvidence) selectedNativeOriginResult(h *nativeAcceptedHistory, origin data.HeaderHandler,
	hash []byte, result data.BaseExecutionResultHandler, remaining int) ([]byte, error) {
	return e.selectedNativeOriginResultBudget(h, origin, hash, result, &remaining)
}

// The selected-history walk accounts each independently persisted result
// against the same existing native aggregate evidence ceiling.
func (e *drwaFinalityEvidence) selectedNativeOriginResultBudget(h *nativeAcceptedHistory, origin data.HeaderHandler,
	hash []byte, result data.BaseExecutionResultHandler, remaining *int) ([]byte, error) {
	return e.readSelectedNativeOriginResult(h, origin, hash, result, remaining, selectedHistoryRefusal)
}

func (e *drwaFinalityEvidence) selectedNativeOriginResultBudgetPreservingErrors(h *nativeAcceptedHistory, origin data.HeaderHandler,
	hash []byte, result data.BaseExecutionResultHandler, remaining *int) ([]byte, error) {
	return e.readSelectedNativeOriginResult(h, origin, hash, result, remaining, selectedHistoryRaw)
}

func (e *drwaFinalityEvidence) readSelectedNativeOriginResult(h *nativeAcceptedHistory, origin data.HeaderHandler,
	hash []byte, result data.BaseExecutionResultHandler, remaining *int, faults selectedHistoryFaultMode) ([]byte, error) {
	root, err := e.validateSelectedNativeOriginResult(h, origin, hash, result)
	if err != nil {
		return nil, err
	}
	size, err := e.readSelectedNativeResult(hash, origin.GetEpoch(), result, *remaining, faults)
	if err != nil {
		return nil, err
	}
	*remaining -= size
	return bytes.Clone(root), nil
}

func (e *drwaFinalityEvidence) validateSelectedNativeOriginResult(h *nativeAcceptedHistory, origin data.HeaderHandler,
	hash []byte, result data.BaseExecutionResultHandler) ([]byte, error) {
	if check.IfNil(origin) || !origin.IsHeaderV3() || check.IfNil(result) {
		return nil, drwa.ErrFinalityImport
	}
	switch v := result.(type) {
	case *block.MetaExecutionResult:
		if h.shard != core.MetachainShardId || v.ExecutionResult == nil || v.ExecutionResult.BaseExecutionResult == nil {
			return nil, drwa.ErrFinalityImport
		}
	case *block.ExecutionResult:
		if h.shard == core.MetachainShardId || v.BaseExecutionResult == nil {
			return nil, drwa.ErrFinalityImport
		}
	default:
		return nil, drwa.ErrFinalityImport
	}
	root := result.GetRootHash()
	if !bytes.Equal(result.GetHeaderHash(), hash) || len(root) != e.hasher.Size() ||
		result.GetHeaderNonce() != origin.GetNonce() || result.GetHeaderRound() != origin.GetRound() ||
		result.GetHeaderEpoch() != origin.GetEpoch() {
		return nil, drwa.ErrFinalityImport
	}
	return root, nil
}

// Read the same exact epoch-bound writer bytes for the selected parent and
// carried result. The caller retains its original aggregate byte allowance.
func (e *drwaFinalityEvidence) readSelectedNativeResult(hash []byte, epoch uint32,
	result data.BaseExecutionResultHandler, limit int, faults selectedHistoryFaultMode) (int, error) {
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		return 0, faults.executionError(err)
	}
	if check.IfNil(storer) {
		if faults == selectedHistoryD01 {
			return 0, vm.ErrDRWAExecution
		}
		return 0, drwa.ErrFinalityImport
	}
	read := storer.GetFromEpoch
	if faults == selectedHistoryInitial {
		read = func(key []byte, selectedEpoch uint32) ([]byte, error) {
			stored, readErr := storer.GetFromEpoch(key, selectedEpoch)
			if errors.Is(readErr, storage.ErrKeyNotFound) ||
				errors.Is(readErr, storage.ErrPersisterNotFoundForEpoch) || storage.IsNotFoundInStorageErr(readErr) {
				return storageFactory.ReadDRWAReplayRecord(e.storage, dataRetriever.ExecutionResultsUnit, key)
			}
			return stored, readErr
		}
	}
	return e.compareSelectedNativeResult(read, hash, epoch, result, limit, faults)
}

func (e *drwaFinalityEvidence) compareSelectedNativeResult(read func([]byte, uint32) ([]byte, error),
	hash []byte, epoch uint32, result data.BaseExecutionResultHandler, limit int, faults selectedHistoryFaultMode) (int, error) {
	stored, err := read(hash, epoch)
	if err != nil {
		return 0, faults.storageError(err)
	}
	if len(stored) == 0 || len(stored) > limit {
		return 0, drwa.ErrFinalityImport
	}
	encoded, err := e.marshaller.Marshal(result)
	if err != nil {
		return 0, faults.executionError(err)
	}
	if !bytes.Equal(encoded, stored) {
		return 0, drwa.ErrFinalityImport
	}
	return len(stored), nil
}

// VerifyNativeInitialCanonicalHistory exposes only this classified native
// finality source's accepted-genesis and selected local path check. This
// alone cannot establish the independent exclusive protected-head owner
// or own-shard applicability. Fresh meta composition is separate.
func (e *drwaFinalityEvidence) VerifyNativeInitialCanonicalHistory(binding drwa.NativeInitialPlaneBinding) error {
	return e.verifySelectedNativeHistoryFullDepth(binding)
}

var _ drwa.NativeInitialPlaneCanonicalSource = (*drwaFinalityEvidence)(nil)

// verifySelectedNativeHistory authenticates every link of the one selected
// local path back to the actual accepted genesis. It is bounded by the
// already selected aggregate evidence byte ceiling; it creates no pins,
// record, new limit, network request, global scan or history assertion.
//
// This method supplies only the native prerequisite and ownership of
// selected ancestry. Neither native
// consumer may treat it as exclusive plane/holder head history, own-shard
// INITIAL applicability or retained original holder authority.
// Once those independent approved owners are present, their exact interfaces
// can use the same native path without a separate registry or authority.
func (e *drwaFinalityEvidence) verifySelectedNativeHistory(binding drwa.NativeInitialPlaneBinding, origin []byte) error {
	_, err := e.readSelectedNativeHistory(binding, origin)
	return err
}

// verifySelectedNativeHistoryFullDepth is reserved for INITIAL release and
// state continuity. Each authenticated native record is charged against the
// admitted per-read ceiling, but the number of selected ancestors is not a
// fixed admission cutoff. Other consumers retain their aggregate work limit.
func (e *drwaFinalityEvidence) verifySelectedNativeHistoryFullDepth(binding drwa.NativeInitialPlaneBinding) error {
	return e.meteredInitialNativeHistory(binding, initialNativeCanonical, nil, nil)
}

// readSelectedNativeHistory returns a detached local committed origin root
// only if the exact result is present in a later selected native header
// and the original execution-result persistence owner. No caller root is used.
func (e *drwaFinalityEvidence) readSelectedNativeHistory(binding drwa.NativeInitialPlaneBinding, origin []byte) ([]byte, error) {
	return e.walkSelectedNativeHistory(binding, origin, nil, nil, nil)
}

// nativeSelectedHolderSuccessDataReader is a private local DATA read. The
// source, not a caller, selects the admitted local history root and allocates
// the remaining existing aggregate evidence budget to the original workset
// reader. The independent original terminal/authority and canonical holder
// head obligations remain outside this capability.
type nativeSelectedHolderSuccessDataReader func(drwa.NativeInitialPlaneBinding, []byte, drwa.NativeHolderCanonicalHead) (drwa.NativeHolderSuccessRead, int, error)

func (e *drwaFinalityEvidence) bindSelectedHolderSuccessData(reader drwa.NativeHolderSuccessDataReader) nativeSelectedHolderSuccessDataReader {
	if e == nil || e.history == nil || e.history.shard == core.MetachainShardId || reader == nil {
		return nil
	}
	h := e.history
	return func(binding drwa.NativeInitialPlaneBinding, key []byte, head drwa.NativeHolderCanonicalHead) (drwa.NativeHolderSuccessRead, int, error) {
		var none drwa.NativeHolderSuccessRead
		size := e.hasher.Size()
		if len(key) == 0 || len(key) > h.maxBytes || len(head.Version) != 8 ||
			len(head.Origin) != size || len(head.Commitment) != size {
			return none, 0, drwa.ErrFinalityImport
		}
		key = bytes.Clone(key)
		head = drwa.NativeHolderCanonicalHead{Version: bytes.Clone(head.Version), Commitment: bytes.Clone(head.Commitment), Origin: bytes.Clone(head.Origin)}

		var remaining int
		root, err := e.walkSelectedNativeHistory(binding, head.Origin, nil, nil, &remaining)
		if err != nil || remaining <= 0 || remaining > h.maxBytes {
			return none, 0, drwa.ErrFinalityImport
		}
		used := h.maxBytes - remaining
		read, worksetBytes, err := reader(root, key, head, remaining)
		if worksetBytes < 0 || worksetBytes > remaining {
			return none, used, drwa.ErrFinalityImport
		}
		used += worksetBytes
		if err != nil || worksetBytes == 0 || len(read.DecisionEnvelope) == 0 || len(read.Association) == 0 {
			return none, used, drwa.ErrFinalityImport
		}
		// The detached original workset must still belong to the same
		// independently selected native predecessor and accepted genesis.
		if err = e.acceptedNativeGenesis(h, binding); err != nil {
			return none, used, err
		}
		if _, _, err = e.selectedNativeHistoryParent(h, binding); err != nil {
			return none, used, err
		}
		return read, used, nil
	}
}

// ReadNativeRetainedHolderAssociationData selects the original execution
// root independently from the current native chain, then permits the original
// source's registered data reader to consume the remaining shared byte
// allowance. This is association data, not a success or authority certificate.
func (e *drwaFinalityEvidence) ReadNativeRetainedHolderAssociationData(header *drwa.HeaderTimeContext,
	key []byte, head drwa.NativeHolderCanonicalHead, parent, root []byte) (drwa.NativeHolderSuccessRead, error) {
	var none drwa.NativeHolderSuccessRead
	if e == nil || e.history == nil || e.holderSuccessData == nil || header == nil {
		return none, drwa.ErrFinalityImport
	}
	h := e.history
	executing, shard := header.HeaderIdentity()
	actualShard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || shard != h.shard || actualShard != shard || shard == core.MetachainShardId || nonce == 0 ||
		len(head.Origin) != e.hasher.Size() {
		return none, drwa.ErrFinalityImport
	}
	prior, selected, selectedRoot := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(prior) || prior.GetNonce() != nonce-1 || prior.GetEpoch() > epoch || prior.GetRound() >= round ||
		!bytes.Equal(parent, selected) || !bytes.Equal(root, selectedRoot) {
		return none, drwa.ErrFinalityImport
	}
	identity := h.deployment()
	if identity == nil {
		return none, drwa.ErrFinalityImport
	}
	meta := &block.MetaBlock{}
	if err = e.marshaller.Unmarshal(meta, identity.Header()); err != nil {
		return none, drwa.ErrFinalityImport
	}
	binding := drwa.NativeInitialPlaneBinding{Shard: shard, Executing: executing,
		Predecessor: bytes.Clone(selected), Root: bytes.Clone(selectedRoot), Domain: identity.Domain(),
		GenesisHash: identity.GenesisHash(), GenesisRoot: meta.GetRootHash()}
	read, _, err := e.holderSuccessData(binding, key, head)
	if err != nil {
		return none, err
	}
	actualShard, afterEpoch, afterNonce, afterRound, err := header.ExecutionCoordinates()
	afterExecuting, afterShard := header.HeaderIdentity()
	if err != nil || actualShard != shard || afterShard != shard || afterEpoch != epoch ||
		afterNonce != nonce || afterRound != round || !bytes.Equal(afterExecuting, executing) {
		return none, drwa.ErrFinalityImport
	}
	return read, nil
}

var _ drwa.NativeHolderRetainedAssociationDataSource = (*drwaFinalityEvidence)(nil)

// VerifyNativeInitialSelectedState is a necessary committed-state prerequisite
// only. It traverses the same authenticated selected local header path and
// visits each exact committed execution root, never a root supplied by the
// caller. It is not the independent historic protected-writer invariant or
// the shard's authoritative plane applicability proof.
func (e *drwaFinalityEvidence) VerifyNativeInitialSelectedState(binding drwa.NativeInitialPlaneBinding, verify func(root []byte, genesis bool) error) error {
	if verify == nil {
		return drwa.ErrFinalityImport
	}
	return e.meteredInitialNativeHistory(binding, initialNativeState, verify, nil)
}

var _ drwa.NativeInitialPlaneSelectedStateSource = (*drwaFinalityEvidence)(nil)

// bindLocalActivation retains the same independently loaded joint-enable
// predicate as the original classified shard processing constructor.
func (h *nativeAcceptedHistory) bindLocalActivation(candidate *factoryCore.DRWAConfigurationCandidate) {
	if h == nil || h.shard == core.MetachainShardId || candidate == nil {
		return
	}
	h.localActivation = func(epoch uint32, round uint64) (bool, error) {
		if !candidate.Enabled(epoch, round) {
			return false, nil
		}
		return true, candidate.CheckEnforcedBlock(epoch, round)
	}
}

// VerifyNativeInitialOwnShardApplicability observes the local evaluated joint
// enable and its selected committed ancestry, through the same original
// native header/result/root walk. It never asserts that a release was
// actually executed or that metachain authority history was complete;
// those remain separate required facts of the independent history source.
func (e *drwaFinalityEvidence) VerifyNativeInitialOwnShardApplicability(header *drwa.HeaderTimeContext,
	binding drwa.NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	if e == nil || e.history == nil || e.history.localActivation == nil ||
		binding.Shard == core.MetachainShardId || verify == nil || header == nil {
		return drwa.ErrFinalityImport
	}
	identity, shard := header.HeaderIdentity()
	actualShard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || shard != binding.Shard || actualShard != shard ||
		!bytes.Equal(identity, binding.Executing) {
		return drwa.ErrFinalityImport
	}
	active, err := e.history.localActivation(epoch, round)
	if err != nil || !active || nonce == 0 {
		return drwa.ErrFinalityImport
	}
	// Walk backwards from the currently enabled evaluated header. The
	// accepted genesis is dormant, not an application receipt. Every
	// committed enabled ancestor must be in a contiguous suffix followed
	// only by the dormant prefix under this exact admitted configuration.
	err = e.meteredInitialNativeHistory(binding, initialNativeOwnShard, verify, func(parent data.HeaderHandler) error {
		cursor := e.initialNativeCursor
		if cursor == nil {
			return drwa.ErrFinalityImport
		}
		if cursor.First {
			if parent.GetNonce() != nonce-1 || parent.GetEpoch() > epoch || parent.GetRound() >= round {
				return drwa.ErrFinalityImport
			}
			cursor.First = false
		}
		active, e := e.history.localActivation(parent.GetEpoch(), parent.GetRound())
		if e != nil || (cursor.Dormant && active) {
			return drwa.ErrFinalityImport
		}
		cursor.Dormant = cursor.Dormant || !active
		return nil
	})
	if err != nil {
		return err
	}
	actualShard, afterEpoch, afterNonce, afterRound, err := header.ExecutionCoordinates()
	if err != nil || actualShard != shard || epoch != afterEpoch || nonce != afterNonce || round != afterRound {
		return drwa.ErrFinalityImport
	}
	return nil
}

var _ drwa.NativeInitialOwnShardApplicabilitySource = (*drwaFinalityEvidence)(nil)

// selectedHistoryCarriedResults gathers only the results embedded in the
// actual selected descendant. Each must be an exact earlier native result;
// unknown, missing or ambiguous membership cannot prove full state history.
func selectedHistoryCarriedResults(h *nativeAcceptedHistory, parent data.HeaderHandler, carried map[string]data.BaseExecutionResultHandler, size int) error {
	for _, result := range parent.GetExecutionResultsHandlers() {
		if check.IfNil(result) {
			return drwa.ErrFinalityImport
		}
		switch v := result.(type) {
		case *block.ExecutionResult:
			if h.shard == core.MetachainShardId || v.BaseExecutionResult == nil {
				return drwa.ErrFinalityImport
			}
		case *block.MetaExecutionResult:
			if h.shard != core.MetachainShardId || v.ExecutionResult == nil || v.ExecutionResult.BaseExecutionResult == nil {
				return drwa.ErrFinalityImport
			}
		default:
			return drwa.ErrFinalityImport
		}
		hash := result.GetHeaderHash()
		if len(hash) != size || result.GetHeaderNonce() >= parent.GetNonce() || result.GetHeaderNonce() <= h.genesisNonce || carried[string(hash)] != nil {
			return drwa.ErrFinalityImport
		}
		carried[string(hash)] = result
	}
	return nil
}

func (e *drwaFinalityEvidence) selectedHistoryRoot(h *nativeAcceptedHistory, parent data.HeaderHandler, hash []byte,
	binding drwa.NativeInitialPlaneBinding, carried map[string]data.BaseExecutionResultHandler, remaining *int, faults selectedHistoryFaultMode) ([]byte, error) {
	if bytes.Equal(hash, binding.Predecessor) {
		// The executed predecessor and its exact persisted result have
		// already been independently authenticated by this same walk.
		return bytes.Clone(binding.Root), nil
	}
	if !parent.IsHeaderV3() {
		// Legacy native headers commit their own exact execution root.
		// A carried v3 result cannot replace a legacy root.
		if len(parent.GetRootHash()) != e.hasher.Size() || carried[string(hash)] != nil {
			return nil, drwa.ErrFinalityImport
		}
		return bytes.Clone(parent.GetRootHash()), nil
	}
	result := carried[string(hash)]
	root, err := e.readSelectedNativeOriginResult(h, parent, hash, result, remaining, faults)
	if err != nil {
		return nil, err
	}
	delete(carried, string(hash))
	return root, nil
}

// INITIAL spills only unresolved, authenticated carried results. Every
// original result is still checked against its exact committed native slot.
func (e *drwaFinalityEvidence) selectedHistoryRootSpill(h *nativeAcceptedHistory, parent data.HeaderHandler, hash []byte,
	binding drwa.NativeInitialPlaneBinding, spill *drwa.InitialCarriedStore, remaining *int, faults selectedHistoryFaultMode) ([]byte, error) {
	if bytes.Equal(hash, binding.Predecessor) {
		return bytes.Clone(binding.Root), nil
	}
	raw, present, err := spill.Get(hash)
	if err != nil {
		return nil, err
	}
	if !parent.IsHeaderV3() {
		if present || len(parent.GetRootHash()) != e.hasher.Size() {
			return nil, drwa.ErrFinalityImport
		}
		return bytes.Clone(parent.GetRootHash()), nil
	}
	if !present {
		return nil, drwa.ErrFinalityImport
	}
	var result data.BaseExecutionResultHandler
	if h.shard == core.MetachainShardId {
		result = &block.MetaExecutionResult{}
	} else {
		result = &block.ExecutionResult{}
	}
	if e.marshaller.Unmarshal(result, raw) != nil {
		return nil, drwa.ErrFinalityImport
	}
	root, err := e.readSelectedNativeOriginResult(h, parent, hash, result, remaining, faults)
	if err != nil || spill.Delete(hash) != nil {
		return nil, drwa.ErrFinalityImport
	}
	return root, nil
}

func (e *drwaFinalityEvidence) selectedHistoryCarriedResultsSpill(h *nativeAcceptedHistory, parent data.HeaderHandler,
	spill *drwa.InitialCarriedStore, size int) error {
	current := make(map[string]data.BaseExecutionResultHandler)
	if err := selectedHistoryCarriedResults(h, parent, current, size); err != nil {
		return err
	}
	for hash, result := range current {
		raw, err := e.marshaller.Marshal(result)
		if err != nil || spill.Put([]byte(hash), raw) != nil {
			return drwa.ErrFinalityImport
		}
	}
	return nil
}

func (e *drwaFinalityEvidence) walkSelectedNativeHistory(binding drwa.NativeInitialPlaneBinding, origin []byte, verify func([]byte, bool) error, visit func(data.HeaderHandler) error, remainingOut *int) ([]byte, error) {
	return e.readSelectedNativeHistoryWalk(binding, origin, verify, visit, remainingOut, selectedHistoryRefusal)
}

// INITIAL reads each authenticated record under its configured byte ceiling.
// The selected nonce ancestry bounds the number of steps; unlike a single
// aggregate read, an old but complete chain has no fixed age cutoff.
func (e *drwaFinalityEvidence) walkSelectedNativeInitialHistory(binding drwa.NativeInitialPlaneBinding,
	verify func([]byte, bool) error, visit func(data.HeaderHandler) error) error {
	_, err := e.readSelectedNativeHistoryWalk(binding, nil, verify, visit, nil, selectedHistoryInitial)
	return err
}

func (e *drwaFinalityEvidence) readSelectedNativeHistoryWalk(binding drwa.NativeInitialPlaneBinding, origin []byte,
	verify func([]byte, bool) error, visit func(data.HeaderHandler) error, remainingOut *int,
	faults selectedHistoryFaultMode) (out []byte, outErr error) {
	if e == nil || e.history == nil {
		return nil, drwa.ErrFinalityImport
	}
	h := e.history
	size := e.hasher.Size()
	if binding.Shard != h.shard || len(binding.Executing) != size || len(binding.Predecessor) != size ||
		len(binding.Root) != size || len(binding.Domain) != size || len(binding.GenesisHash) != size ||
		len(binding.GenesisRoot) != size || bytes.Equal(binding.Executing, binding.Predecessor) ||
		(len(origin) != 0 && len(origin) != size) {
		return nil, drwa.ErrFinalityImport
	}
	if err := e.acceptedNativeGenesis(h, binding); err != nil {
		return nil, err
	}
	_, resultBytes, err := e.readSelectedNativeHistoryParent(h, binding, faults)
	if err != nil {
		return nil, err
	}
	remaining := h.maxBytes - resultBytes
	if faults == selectedHistoryInitial {
		remaining = h.maxBytes
	}
	hash := bytes.Clone(binding.Predecessor)
	var child data.HeaderHandler
	// A holder origin, when requested, is the actual execution header hash.
	// The scan still traverses the whole selected path; merely reaching that
	// origin is not accepted holder authority or a complete head history.
	foundOrigin := len(origin) == 0
	var carried data.BaseExecutionResultHandler
	var originHeader data.HeaderHandler
	var carriedHistory map[string]data.BaseExecutionResultHandler
	var spill *drwa.InitialCarriedStore
	if verify != nil {
		if faults == selectedHistoryInitial {
			spill, err = drwa.NewInitialCarriedStore()
			if err != nil {
				return nil, err
			}
			defer func() {
				if spill.Close() != nil && outErr == nil {
					outErr = drwa.ErrFinalityImport
				}
			}()
		} else {
			carriedHistory = make(map[string]data.BaseExecutionResultHandler)
		}
	}
	for {
		if faults == selectedHistoryInitial && child != nil {
			remaining = h.maxBytes
		}
		parent, readErr := e.readCanonicalStoredHeader(h, hash, &remaining, faults)
		if readErr != nil {
			return nil, readErr
		}
		// The first stored header and the selected native parent were
		// already independently bound to the same exact canonical hash.
		if child != nil {
			if linkErr := h.validator.IsHeaderConstructionValid(child, parent); linkErr != nil {
				return nil, faults.linkError(linkErr)
			}
		}
		if bytes.Equal(hash, h.genesisHash) {
			if verify != nil {
				root := parent.GetRootHash()
				empty := len(carriedHistory) == 0
				if spill != nil {
					empty, readErr = spill.Empty()
				}
				if len(root) != size || readErr != nil || !empty {
					return nil, drwa.ErrFinalityImport
				}
				if readErr = verify(bytes.Clone(root), true); readErr != nil {
					return nil, readErr
				}
			}
			break
		}
		if bytes.Equal(hash, origin) {
			foundOrigin = true
			originHeader = parent
		} else if !foundOrigin {
			// Only selected descendants of the original can carry its
			// result. Multiple matching carrying observations are ambiguous.
			for _, result := range parent.GetExecutionResultsHandlers() {
				if check.IfNil(result) {
					return nil, drwa.ErrFinalityImport
				}
				// A nested missing field is invalid native result data,
				// not evidence of a different origin.
				switch v := result.(type) {
				case *block.ExecutionResult:
					if v.BaseExecutionResult == nil {
						return nil, drwa.ErrFinalityImport
					}
				case *block.MetaExecutionResult:
					if v.ExecutionResult == nil || v.ExecutionResult.BaseExecutionResult == nil {
						return nil, drwa.ErrFinalityImport
					}
				default:
					return nil, drwa.ErrFinalityImport
				}
				if !bytes.Equal(result.GetHeaderHash(), origin) {
					continue
				}
				if carried != nil {
					return nil, drwa.ErrFinalityImport
				}
				carried = result
			}
		}
		if parent.GetNonce() <= h.genesisNonce || !bytes.Equal(parent.GetChainID(), h.chainID) ||
			h.integrity.Verify(parent) != nil {
			return nil, drwa.ErrFinalityImport
		}
		if visit != nil {
			if readErr = visit(parent); readErr != nil {
				return nil, readErr
			}
		}
		if verify != nil {
			var root []byte
			var rootErr error
			if spill != nil {
				root, rootErr = e.selectedHistoryRootSpill(h, parent, hash, binding, spill, &remaining, faults)
			} else {
				root, rootErr = e.selectedHistoryRoot(h, parent, hash, binding, carriedHistory, &remaining, faults)
			}
			if rootErr != nil {
				return nil, rootErr
			}
			if rootErr = verify(root, false); rootErr != nil {
				return nil, rootErr
			}
			if spill != nil {
				rootErr = e.selectedHistoryCarriedResultsSpill(h, parent, spill, size)
			} else {
				rootErr = selectedHistoryCarriedResults(h, parent, carriedHistory, size)
			}
			if rootErr != nil {
				return nil, rootErr
			}
		}
		child, hash = parent, bytes.Clone(parent.GetPrevHash())
	}
	var root []byte
	if len(origin) != 0 {
		root, err = e.readSelectedNativeOriginResult(h, originHeader, origin, carried, &remaining, faults)
		if err != nil {
			return nil, err
		}
	}
	// Re-observe both actual owners after traversing storage. A reorg or
	// identity close cannot turn a detached path into current evidence.
	if err = e.acceptedNativeGenesis(h, binding); err != nil {
		return nil, err
	}
	_, _, err = e.readSelectedNativeHistoryParent(h, binding, faults)
	if err != nil {
		return nil, err
	}
	if !foundOrigin {
		return nil, drwa.ErrFinalityImport
	}
	if remainingOut != nil {
		*remainingOut = remaining
	}
	return root, nil
}
