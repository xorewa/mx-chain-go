package processing

import (
	"bytes"
	"context"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// ReadFinalizedRegistrationResult is the original local native evidence
// owner's bounded history observation for one already-held registration
// reference. It selects its own journal's exact origin and actual current
// finalized shard tuple. It does not attest an applied LEG, S/H/M/B, INITIAL,
// or an ACK; the original retention consumer still verifies the item/root.
func (e *drwaFinalityEvidence) ReadFinalizedRegistrationResult(ctx context.Context, ref drwa.RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
	if e == nil || e.history == nil || ctx == nil || ctx.Err() != nil {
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
		return nil, nil, drwa.ErrFinalityImport
	}
	meta := &block.MetaBlock{}
	if err = e.marshaller.Unmarshal(meta, identity.Header()); err != nil {
		return nil, nil, err
	}
	genesis := drwa.NativeInitialPlaneBinding{Domain: identity.Domain(), GenesisHash: identity.GenesisHash(), GenesisRoot: meta.GetRootHash()}
	if err = e.acceptedNativeGenesis(h, genesis); err != nil {
		return nil, nil, err
	}
	nonce, hash, root := h.chain.GetFinalBlockInfo()
	size := e.hasher.Size()
	if len(hash) != size || len(root) != size || nonce <= selected.GetNonce() || selected.GetNonce() <= h.genesisNonce {
		return nil, nil, drwa.ErrFinalityImport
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
		return nil, nil, err
	}
	afterNonce, afterHash, afterRoot := h.chain.GetFinalBlockInfo()
	afterStartNonce, afterStartHash, startErr := registrationFinalizedHistoryStart(h, anchor, size)
	if ctx.Err() != nil || afterNonce != anchor.GetNonce() || !bytes.Equal(afterHash, anchor.GetHash()) || !bytes.Equal(afterRoot, anchor.GetRootHash()) ||
		startErr != nil || afterStartNonce != startNonce || !bytes.Equal(afterStartHash, startHash) ||
		e.acceptedNativeGenesis(h, genesis) != nil {
		return nil, nil, drwa.ErrFinalityImport
	}
	return anchor, result, nil
}

// readRegistrationFinalizedPath is local to the already-selected native
// registration origin. No external selector or retained authority is exposed.
func (e *drwaFinalityEvidence) readRegistrationFinalizedPath(ctx context.Context, h *nativeAcceptedHistory,
	selected data.HeaderHandler, originHash, originRecord []byte, anchor common.BlockInfo, startNonce uint64, startHash []byte,
) (data.BaseExecutionResultHandler, error) {
	remaining := h.maxBytes
	size := e.hasher.Size()
	cursor := bytes.Clone(startHash)
	anchorSeen := false
	var child data.HeaderHandler
	carried := make(map[string]data.BaseExecutionResultHandler)
	for {
		if ctx.Err() != nil {
			return nil, drwa.ErrFinalityImport
		}
		parent, readErr := e.canonicalStoredHeader(h, cursor, &remaining)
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
				root, err := e.selectedNativeOriginResultBudget(h, parent, cursor, carried[string(cursor)], &remaining)
				if err != nil || !bytes.Equal(root, anchor.GetRootHash()) || parent.GetNonce() != anchor.GetNonce() {
					return nil, drwa.ErrFinalityImport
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
			if _, err := e.selectedNativeOriginResultBudget(h, parent, cursor, result, &remaining); err != nil {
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
	if nonce <= anchor.GetNonce() || len(hash) != size {
		return 0, nil, drwa.ErrFinalityImport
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

func (e *drwaFinalityEvidence) verifyRegistrationFinalizedAnchor(h *nativeAcceptedHistory, header data.HeaderHandler, anchor common.BlockInfo, remaining *int) error {
	if header.GetNonce() != anchor.GetNonce() {
		return drwa.ErrFinalityImport
	}
	storer, err := e.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil || check.IfNil(storer) {
		return drwa.ErrFinalityImport
	}
	raw, err := storer.GetFromEpoch(anchor.GetHash(), header.GetEpoch())
	if err != nil || len(raw) == 0 || len(raw) > *remaining {
		return drwa.ErrFinalityImport
	}
	result, err := process.UnmarshalShardExecutionResult(e.marshaller, raw)
	if err != nil || check.IfNil(result) {
		return drwa.ErrFinalityImport
	}
	root, err := e.selectedNativeOriginResultBudget(h, header, anchor.GetHash(), result, remaining)
	if err != nil || !bytes.Equal(root, anchor.GetRootHash()) {
		return drwa.ErrFinalityImport
	}
	return nil
}
