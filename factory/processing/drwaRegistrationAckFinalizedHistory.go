package processing

import (
	"bytes"
	"context"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// ReadFinalizedRegistrationResult is the original local native evidence
// owner's bounded history observation for one already-held registration
// reference. It selects its own journal's exact origin and actual current
// finalized shard tuple. It does not attest an applied LEG, S/H/M/B, INITIAL,
// or an ACK; the original retention consumer still verifies the item/root.
func (e *drwaFinalityEvidence) ReadFinalizedRegistrationResult(ctx context.Context, ref drwa.RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
	if e == nil || e.history == nil {
		return nil, nil, e.nativeHistoryUnbound("registration ACK history")
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, drwa.ErrFinalityImport
	}
	h := e.history
	if h.shard == core.MetachainShardId || ref.Shard != h.shard || ref.Leg != h.shard {
		return nil, nil, drwa.ErrFinalityImport
	}
	records, err := e.RegistrationAckSourceRecords(ref)
	if err != nil {
		return nil, nil, err
	}
	var origin *drwa.RegistrationAckRecordSnapshot
	for i := range records {
		record := &records[i]
		if record.Unit == dataRetriever.BlockHeaderUnit {
			if origin != nil || record.Shard != h.shard {
				return nil, nil, drwa.ErrFinalityImport
			}
			origin = record
		}
	}
	if origin == nil {
		return nil, nil, drwa.ErrFinalityImport
	}
	selected, err := process.UnmarshalShardHeaderV3(e.marshaller, origin.Record)
	if err != nil || check.IfNil(selected) || !bytes.Equal(e.hasher.Compute(string(origin.Record)), origin.Hash) ||
		selected.GetShardID() != h.shard || selected.GetEpoch() != origin.Epoch {
		return nil, nil, drwa.ErrFinalityImport
	}
	// Reuse the same independently admitted local identity/genesis owner.
	// Only its identity fields are read; no INITIAL capability is asserted.
	identity := h.deployment()
	if identity == nil {
		return nil, nil, h.deploymentFault()
	}
	meta := &block.MetaBlock{}
	if err = e.marshaller.Unmarshal(meta, identity.Header()); err != nil {
		// This node's own open identity record (S2).
		return nil, nil, vm.DRWALocalRecordFault("deployment identity header", drwa.ErrFinalityImport, err)
	}
	genesis := drwa.NativeInitialPlaneBinding{Domain: identity.Domain(), GenesisHash: identity.GenesisHash(), GenesisRoot: meta.GetRootHash()}
	if err = e.acceptedNativeGenesis(h, genesis); err != nil {
		return nil, nil, err
	}
	if selected.GetNonce() <= h.genesisNonce {
		return nil, nil, drwa.ErrFinalityImport
	}
	nonce, hash, root := h.chain.GetFinalBlockInfo()
	size := e.hasher.Size()
	pendingSelection := drwa.NativeWorkPending(drwa.ErrFinalityImport)
	if len(hash) != size || len(root) != size || nonce <= selected.GetNonce() {
		// This node's finalized chain has not yet passed the held origin:
		// the reference awaits history. Each native writer publication
		// wakes the observer again (shardblock.go, writer publication), so
		// the read is retried; it is never a refusal or a stop.
		return nil, nil, pendingSelection
	}
	anchor := holders.NewBlockInfo(bytes.Clone(hash), nonce, bytes.Clone(root))
	// The settled header can carry several execution results. Its last
	// result is the chain's final-block tuple, not the settled header hash.
	// Walk the selected settled ancestry so an earlier result carried by
	// that same header is available to the original local reader.
	startNonce, startHash, err := registrationFinalizedHistoryStart(h, anchor, size)
	if err != nil {
		return nil, nil, err
	}
	result, err := e.readRegistrationFinalizedPath(ctx, h, selected, origin.Hash, origin.Record, anchor, startNonce, startHash)
	if err != nil {
		if vm.ClassOfDRWAError(err) == vm.DRWADeterministic {
			afterNonce, afterHash, afterRoot := h.chain.GetFinalBlockInfo()
			if afterNonce != anchor.GetNonce() || !bytes.Equal(afterHash, anchor.GetHash()) || !bytes.Equal(afterRoot, anchor.GetRootHash()) {
				return nil, nil, pendingSelection
			}
		}
		return nil, nil, registrationAckWriterMissClass(h, anchor, err)
	}
	afterNonce, afterHash, afterRoot := h.chain.GetFinalBlockInfo()
	afterStartNonce, afterStartHash, startErr := registrationFinalizedHistoryStart(h, anchor, size)
	genesisErr := e.acceptedNativeGenesis(h, genesis)
	if vm.ClassOfDRWAError(genesisErr) != vm.DRWADeterministic {
		// This node's own identity fault or pending settlement keeps its
		// class; a moved tuple below is only the retried refusal.
		return nil, nil, genesisErr
	}
	if afterNonce != anchor.GetNonce() || !bytes.Equal(afterHash, anchor.GetHash()) || !bytes.Equal(afterRoot, anchor.GetRootHash()) {
		return nil, nil, pendingSelection
	}
	if ctx.Err() != nil ||
		startErr != nil || afterStartNonce != startNonce || !bytes.Equal(afterStartHash, startHash) ||
		genesisErr != nil {
		return nil, nil, drwa.ErrFinalityImport
	}
	return anchor, result, nil
}

// readRegistrationFinalizedPath is local to the already-selected native
// registration origin. No external selector or retained authority is exposed.
func (e *drwaFinalityEvidence) readRegistrationFinalizedPath(ctx context.Context, h *nativeAcceptedHistory,
	selected data.HeaderHandler, originHash, originRecord []byte, anchor common.BlockInfo, startNonce uint64, startHash []byte,
) (data.BaseExecutionResultHandler, error) {
	remaining := h.nativeReadBytes()
	size := e.hasher.Size()
	cursor := bytes.Clone(startHash)
	anchorSeen := false
	var child data.HeaderHandler
	carried := make(map[string]data.BaseExecutionResultHandler)
	for {
		if ctx.Err() != nil {
			return nil, drwa.ErrFinalityImport
		}
		// This node's own committed header and nonce index: a store or
		// stored-record fault is node-local and the per-node budget is this
		// node's configuration (selectedHistoryRegistrationAck).
		parent, readErr := e.readCanonicalStoredHeader(h, cursor, &remaining, selectedHistoryRegistrationAck)
		if readErr != nil {
			return nil, readErr
		}
		if !parent.IsHeaderV3() || !bytes.Equal(parent.GetChainID(), h.chainID) || h.integrity.Verify(parent) != nil ||
			parent.GetNonce() < selected.GetNonce() || (child != nil && h.validator.IsHeaderConstructionValid(child, parent) != nil) {
			return nil, drwa.ErrFinalityImport
		}
		if child == nil && h.registrationSettledHead != nil {
			if err := verifyRegistrationSettledHead(parent, startNonce, anchor); err != nil {
				return nil, err
			}
		}
		if bytes.Equal(cursor, anchor.GetHash()) {
			if h.registrationSettledHead != nil {
				// The selected descendant must carry the anchor's complete
				// result as well as its last-result summary.
				root, err := e.readSelectedNativeOriginResult(h, parent, cursor, carried[string(cursor)], &remaining, selectedHistoryRegistrationAck)
				if err != nil {
					return nil, err
				}
				// The anchor is this node's own final-block tuple; the header
				// and its result are the committed records it names. As in
				// verifyRegistrationFinalizedAnchor, a disagreement is this
				// node's own record, never a fact of the chain.
				if !bytes.Equal(root, anchor.GetRootHash()) || parent.GetNonce() != anchor.GetNonce() {
					return nil, vm.DRWALocalRecordFault("settled finalized anchor", drwa.ErrFinalityImport)
				}
			} else if err := e.verifyRegistrationFinalizedAnchor(h, parent, anchor, &remaining); err != nil {
				return nil, err
			}
			anchorSeen = true
		}
		if bytes.Equal(cursor, originHash) {
			if !anchorSeen {
				return nil, drwa.ErrFinalityImport
			}
			raw, marshalErr := e.marshaller.Marshal(parent)
			if marshalErr != nil || !bytes.Equal(raw, originRecord) {
				return nil, drwa.ErrFinalityImport
			}
			result := carried[string(cursor)]
			if check.IfNil(result) {
				return nil, drwa.ErrFinalityImport
			}
			if _, err := e.readSelectedNativeOriginResult(h, parent, cursor, result, &remaining, selectedHistoryRegistrationAck); err != nil {
				return nil, err
			}
			return result, nil
		}
		if parent.GetNonce() == selected.GetNonce() {
			return nil, drwa.ErrFinalityImport
		}
		if err := selectedHistoryCarriedResults(h, parent, carried, size); err != nil {
			return nil, err
		}
		child, cursor = parent, bytes.Clone(parent.GetPrevHash())
	}
}

// registrationFinalizedHistoryStart uses the original settled-block owner
// when bound by the native shard factory. The older result-anchored path
// remains available only to local constructions without that owner.
func registrationFinalizedHistoryStart(h *nativeAcceptedHistory, anchor common.BlockInfo, size int) (uint64, []byte, error) {
	if h.registrationSettledHead == nil {
		return anchor.GetNonce(), bytes.Clone(anchor.GetHash()), nil
	}
	nonce, hash := h.registrationSettledHead()
	if nonce <= anchor.GetNonce() {
		// The native settled head has not yet passed the finalized anchor
		// (or is not yet produced): the read is retried at the next wake.
		return 0, nil, drwa.NativeWorkPending(drwa.ErrFinalityImport)
	}
	if len(hash) != size {
		return 0, nil, vm.DRWAConfigFault("registration settled head", drwa.ErrFinalityImport)
	}
	return nonce, bytes.Clone(hash), nil
}

// The native shard processor publishes precisely this last-result tuple
// from its settled header. Revalidate that relationship before following
// the persisted canonical path; neither the carrier nor a root alone is
// accepted as registration history.
func verifyRegistrationSettledHead(header data.HeaderHandler, nonce uint64, anchor common.BlockInfo) error {
	if header.GetNonce() != nonce {
		return drwa.ErrFinalityImport
	}
	result, err := common.GetLastBaseExecutionResultHandler(header)
	if err != nil || check.IfNil(result) || result.GetHeaderNonce() != anchor.GetNonce() ||
		!bytes.Equal(result.GetHeaderHash(), anchor.GetHash()) || !bytes.Equal(result.GetRootHash(), anchor.GetRootHash()) {
		return drwa.ErrFinalityImport
	}
	return nil
}

// verifyRegistrationFinalizedAnchor compares this node's own final-block
// tuple (anchor, from its chain handler) with this node's own persisted
// execution result for it. The header is the committed record named by the
// anchor hash (readRegistrationFinalizedPath read it by that hash, and
// readCanonicalStoredHeader checked its bytes hash to it), so nothing here is
// decided by chain data alone: the writer unit, its record, its encoding, its
// agreement with the header and with the anchor, and the per-node read budget
// (nativeReadBytes) are this node's own (node-local, error class rules
// r1 §1.4). No progress cursor is kept: nothing here is pending.
func (e *drwaFinalityEvidence) verifyRegistrationFinalizedAnchor(h *nativeAcceptedHistory, header data.HeaderHandler, anchor common.BlockInfo, remaining *int) error {
	if header.GetNonce() != anchor.GetNonce() {
		return vm.DRWALocalRecordFault("finalized anchor nonce", drwa.ErrFinalityImport)
	}
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		return vm.DRWAConfigFault("execution result writer unit", drwa.ErrFinalityImport, err)
	}
	if check.IfNil(storer) {
		return vm.DRWAConfigFault("execution result writer unit", drwa.ErrFinalityImport)
	}
	raw, err := storer.GetFromEpoch(anchor.GetHash(), header.GetEpoch())
	if err != nil {
		return vm.DRWALocalRecordFault("finalized anchor execution result", drwa.ErrFinalityImport, markRegistrationAckWriterMiss(err))
	}
	if len(raw) == 0 {
		return vm.DRWALocalRecordFault("finalized anchor execution result", drwa.ErrFinalityImport)
	}
	if len(raw) > *remaining {
		return vm.DRWAConfigFault("native read budget", drwa.ErrFinalityImport)
	}
	result, err := process.UnmarshalShardExecutionResult(e.marshaller, raw)
	if err != nil {
		return vm.DRWALocalRecordFault("finalized anchor execution result bytes", drwa.ErrFinalityImport, err)
	}
	if check.IfNil(result) {
		return vm.DRWALocalRecordFault("finalized anchor execution result bytes", drwa.ErrFinalityImport)
	}
	// The nested reader re-reads the same writer record and compares it with
	// the header: every refusal it returns concerns this node's own record or
	// budget here. The raw mode makes the same reads and decisions as the
	// refusal mode and returns the reader's own error, so the cause is kept.
	root, err := e.selectedNativeOriginResultBudgetPreservingErrors(h, header, anchor.GetHash(), result, remaining)
	if err != nil {
		return vm.DRWALocalRecordFault("finalized anchor execution result", drwa.ErrFinalityImport, err)
	}
	if !bytes.Equal(root, anchor.GetRootHash()) {
		return vm.DRWALocalRecordFault("finalized anchor root", drwa.ErrFinalityImport)
	}
	return nil
}

// registrationAckWriterMiss marks a read of this node's own execution-result
// writer record in the ACK walk that found no record. The walk classes it
// node-local (the record fault); only the reader's top level, which holds
// the final tuple the walk started from, decides whether the writer may
// still be in flight (registrationAckWriterMissClass).
type registrationAckWriterMiss struct{ err error }

func (m *registrationAckWriterMiss) Error() string { return m.err.Error() }

func (m *registrationAckWriterMiss) Unwrap() error { return m.err }

func markRegistrationAckWriterMiss(err error) error {
	if err != nil && drwa.NativeHistoryNotHeld(err) {
		return &registrationAckWriterMiss{err: err}
	}
	return err
}

// registrationAckWriterMissClass: the final tuple is published before the
// execution results it names are written (shardblock.go CommitBlock:
// updateState, then saveExecutedData, then the writer publication). Every
// writer record of this walk is named by the anchor or an earlier result,
// so a miss while the anchor is above this node's last writer publication
// may be a record still in flight: pending, retried at the next wake. At
// or below it the writer has written the record: the record fault stays.
func registrationAckWriterMissClass(h *nativeAcceptedHistory, anchor common.BlockInfo, err error) error {
	var miss *registrationAckWriterMiss
	if !errors.As(err, &miss) || !drwa.RegistrationAckWriterInFlight(anchor.GetNonce(), h.registrationWriterPublished, miss.err) {
		return err
	}
	return drwa.NativeWorkPending(errors.Join(drwa.ErrFinalityImport, miss.err))
}
