package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// scopedLegacyWithdrawalOrigin is detached chain DATA of a retained
// withdrawal, not an admission, coapproval, or proof of the independent
// protected-writer invariant. It cannot replace a versioned lineage join.
type scopedLegacyWithdrawalOrigin struct {
	origin, root []byte
}

type scopedLegacyHistoryPhase uint8

const (
	scopedHistoryAbsent scopedLegacyHistoryPhase = iota
	scopedHistoryAdmitted
	scopedHistoryWithdrawn
)

// readScopedLegacyHistoryPhase uses the same bounded detached reader as the
// current native owner. A missing physical key is checked in both layouts;
// an unavailable trie or a versioned standing is not legacy nonmembership.
func (o *scopedReadmissionNativeOwner) readScopedLegacyHistoryPhase(r *holderPriorReader, root, scope, issuer, id, body []byte) (scopedLegacyHistoryPhase, error) {
	phase := scopedHistoryAbsent
	err := r.withNativeSystemTrieMode(root, true, true, func(tracker state.DataTrieTracker) error {
		head, err := o.records.readmissionHeadKey(scope, issuer)
		if err != nil {
			return err
		}
		if err = r.requireNativeHolderItemNonmembership(tracker, head); err != nil {
			return err
		}
		standingKey, err := o.records.standingKey(scope, issuer)
		if err != nil {
			return err
		}
		var values [3][]byte
		for i, key := range [][]byte{standingKey, o.records.key("decision", id), o.records.key("withdrawn", id)} {
			value, _, e := tracker.RetrieveValue(key)
			if e != nil {
				return e
			}
			if len(value) > r.codec.maxBytes {
				return errScopedAdmission
			}
			if len(value) == 0 {
				if e = r.requireNativeHolderItemNonmembership(tracker, key); e != nil {
					return e
				}
			}
			values[i] = bytes.Clone(value)
		}
		standing, decision, tomb := values[0], values[1], values[2]
		switch {
		case len(decision) == 0 && len(tomb) == 0 && (len(standing) == 0 || bytes.Equal(standing, scopedStandingInForce)):
			phase = scopedHistoryAbsent
		case bytes.Equal(decision, body) && len(tomb) == 0 && bytes.Equal(standing, scopedStandingInForce):
			phase = scopedHistoryAdmitted
		case bytes.Equal(decision, body) && bytes.Equal(tomb, body) && bytes.Equal(standing, scopedStandingWithdrawn):
			phase = scopedHistoryWithdrawn
		default:
			return errScopedAdmission
		}
		return nil
	})
	return phase, err
}

// observeSelectedLegacyWithdrawal joins the already authenticated parent data
// to the native selected-history owner. Traverse descending committed roots,
// requiring a withdrawn suffix, a previously admitted decision and absence
// before admission. A block containing both first admission and withdrawal
// cannot be identified by these retained root transitions alone and refuses.
// The result must also be carried by the canonical native P13 result path.
func (o *scopedReadmissionNativeOwner) observeSelectedLegacyWithdrawal(f *FinalityImport, context *HeaderTimeContext,
	scope, issuer, id []byte) (scopedLegacyWithdrawalOrigin, error) {
	var none scopedLegacyWithdrawalOrigin
	prior, err := o.observePriorLegacyWithdrawal(f, context, scope, issuer, id)
	if err != nil {
		return none, err
	}
	r := f.metaControlPrior
	source, ok := f.args.Source.(NativeInitialPlaneSelectedStateSource)
	if !ok || check.IfNil(source) || f.metaControlInitial == nil || !bytes.Equal(f.metaControlInitial.domain, o.records.domain) {
		return none, errReadmissionHistoryUnavailable
	}
	genesisHash, genesisRoot, err := f.metaControlInitial.nativeGenesis(r.codec)
	if err != nil {
		return none, err
	}
	executing, shard := context.HeaderIdentity()
	binding := NativeInitialPlaneBinding{Shard: shard, Executing: executing, Predecessor: prior.predecessor,
		Root: prior.root, Domain: bytes.Clone(o.records.domain), GenesisHash: genesisHash, GenesisRoot: genesisRoot}
	binding, err = f.bindInitialDeployment(binding)
	if err != nil {
		return none, err
	}
	_, _, nonce, _, err := context.ExecutionCoordinates()
	genesis := f.metaControlInitial.chain.GetGenesisHeader()
	if err != nil || check.IfNil(genesis) || nonce <= genesis.GetNonce() || nonce-genesis.GetNonce() <= 1 {
		return none, errReadmissionHistoryUnavailable
	}
	count := nonce - genesis.GetNonce()
	var visited, originDepth uint64
	var originRoot []byte
	previous, sawAdmission, sawGenesis := scopedHistoryWithdrawn, false, false
	err = source.VerifyNativeInitialSelectedState(binding.clone(), func(root []byte, isGenesis bool) error {
		if visited >= count || sawGenesis || isGenesis != (visited == count-1) ||
			(visited == 0 && !bytes.Equal(root, prior.root)) ||
			(isGenesis && !bytes.Equal(root, binding.GenesisRoot)) {
			return errReadmissionHistoryUnavailable
		}
		phase, e := o.readScopedLegacyHistoryPhase(r, root, scope, issuer, id, prior.encoded)
		if e != nil {
			return e
		}
		if phase > previous || (visited == 0 && phase != scopedHistoryWithdrawn) ||
			(isGenesis && phase != scopedHistoryAbsent) {
			return errReadmissionHistoryUnavailable
		}
		if phase == scopedHistoryWithdrawn {
			originDepth, originRoot = visited, bytes.Clone(root)
		}
		sawAdmission = sawAdmission || phase == scopedHistoryAdmitted
		sawGenesis = isGenesis
		previous = phase
		visited++
		return nil
	})
	if err != nil {
		return none, err
	}
	if !sawAdmission || !sawGenesis || visited != count {
		return none, errReadmissionHistoryUnavailable
	}
	origin, err := f.verifySelectedScopedWithdrawalResult(binding, originDepth, originRoot)
	if err != nil {
		return none, err
	}
	if err = r.recheckNativePrior(context, prior); err != nil {
		return none, err
	}
	after, err := f.bindInitialDeployment(binding)
	if err != nil || !after.equal(binding) {
		return none, ErrFinalityImport
	}
	return scopedLegacyWithdrawalOrigin{origin: origin, root: originRoot}, nil
}

// verifySelectedScopedWithdrawalResult uses only the selected execution's
// native predecessor chain. No operation-supplied S, H, B or root enters this
// read. The existing per-operation evidence limit and P13 reader apply; no
// new finality class, storage mutation, acknowledgement or grant is created.
func (f *FinalityImport) verifySelectedScopedWithdrawalResult(binding NativeInitialPlaneBinding, depth uint64, root []byte) ([]byte, error) {
	executing, consumer, _, err := f.ExecutingBlock()
	if err != nil {
		return nil, err
	}
	if binding.Shard != core.MetachainShardId || !bytes.Equal(executing, binding.Executing) ||
		depth == 0 || len(root) != f.args.Hasher.Size() {
		return nil, errReadmissionHistoryUnavailable
	}
	if f.args.RecipientEvidenceBytes <= len(consumer) {
		return nil, errReadmissionHistoryUnavailable
	}
	remaining := f.args.RecipientEvidenceBytes - len(consumer)
	anchor := bytes.Clone(binding.Predecessor)
	w := canonicalResultWitness{Consumer: consumer}
	var carrier *finalityHeader
	var origin *finalityHeader
	var descendants []*finalityHeader
	// The native walk has already proved exact contiguous selected ancestry.
	// First resolve S by its distance from that independently selected parent.
	for i := uint64(0); i <= depth; i++ {
		if remaining <= 0 {
			return nil, errReadmissionHistoryUnavailable
		}
		h, e := f.fetch(binding.Shard, anchor)
		if e != nil {
			return nil, e
		}
		if len(h.raw) > remaining {
			return nil, errReadmissionHistoryUnavailable
		}
		remaining -= len(h.raw)
		if i == depth {
			origin = h
			break
		}
		descendants = append(descendants, h)
		anchor = bytes.Clone(h.header.GetPrevHash())
	}
	// Find the single selected descendant carrying S. Only the prefix from
	// B's predecessor through H participates in the existing P13 proof.
	for _, h := range descendants {
		for _, result := range h.header.GetExecutionResultsHandlers() {
			if !check.IfNil(result) && bytes.Equal(result.GetHeaderHash(), origin.hash) {
				if carrier != nil {
					return nil, ErrFinalityImport
				}
				carrier = h
			}
		}
	}
	if carrier == nil {
		return nil, errReadmissionHistoryUnavailable
	}
	for _, h := range descendants {
		if e := f.attachProof(h); e != nil {
			return nil, e
		}
		if len(h.proof) > remaining {
			return nil, errReadmissionHistoryUnavailable
		}
		remaining -= len(h.proof)
		w.MetaHeaders = append(w.MetaHeaders, h.raw)
		w.MetaProofs = append(w.MetaProofs, h.proof)
		if h == carrier {
			break
		}
	}
	w.Account = AccountItemWitness{Header: carrier.raw, ExecutedHeader: origin.raw}
	projection, err := f.reader.readContext(executing, binding.Shard, binding.Shard, origin.hash, w, f.args.RecipientEvidenceBytes)
	if err != nil {
		return nil, err
	}
	resolved, err := f.reader.accounts.executionRootOf(binding.Shard, projection.carryingHeader, projection.executedHeader, origin.hash)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(resolved, root) {
		return nil, ErrFinalityImport
	}
	if err = f.verifyNativeResultRecord(origin.hash, projection); err != nil {
		return nil, err
	}
	return bytes.Clone(origin.hash), nil
}
