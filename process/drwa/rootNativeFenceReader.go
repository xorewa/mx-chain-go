package drwa

import (
	"bytes"
	"errors"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// nativeRootReadContext is selected by the original importer, never a
// requester-chosen root. The independent native history owner must prove
// applicability, current lineage, exclusive writer/history and canonical
// phase/credits at this exact evaluated block and retained execution parent.
type nativeRootReadContext struct {
	shard                        uint32
	executing, predecessor, root []byte
}

// nativeRootSelection is a source-owned detached specification for the
// existing O250 representation. The fence coordinate is supplied by the
// admitted physical owner: O250 did not allocate its key. Its explicit
// initial record is not inferred from nonmembership. No source is installed
// by this component and all fixture selections remain test-scoped.
func (c nativeRootReadContext) clone() nativeRootReadContext {
	return nativeRootReadContext{c.shard, bytes.Clone(c.executing), bytes.Clone(c.predecessor), bytes.Clone(c.root)}
}

type nativeRootSelection struct {
	version     r04VersionDraft
	fenceKey    []byte
	progress    *RootTransitionProgress
	transition  *r04TransitionFields
	localActive bool
}

type nativeRootHistorySource interface {
	// Resolve the complete required lineage set for this current CEB.
	// Nil is unavailable, not an empty applicable set.
	selectVerifiedRootLineages(nativeRootReadContext, []byte, uint64, []byte) ([]RootLineage, error)
	// Independently verify the exact applied lineage, canonical phase,
	// all credited ACKs and initial/exclusive-owner history. The returned
	// specification is also checked against the actual selected trie.
	selectVerifiedRoot(nativeRootReadContext, RootLineage) (nativeRootSelection, error)
	IsInterfaceNil() bool
}

// nativeRootFenceReader is a block-scoped read-only receiver for both
// existing root consumers. It opens only the original private selected
// predecessor, not mutable live accounts or caller-provided proof roots.
// Actual admission/physical-key deployment and history owner remain HOLD.
type nativeRootFenceReader struct {
	prior   *holderPriorReader
	header  *HeaderTimeContext
	mapping *r04FieldMapping
	source  nativeRootHistorySource
}

func newNativeRootFenceReader(prior *holderPriorReader, header *HeaderTimeContext, source nativeRootHistorySource) (*nativeRootFenceReader, error) {
	if prior == nil || header == nil || check.IfNil(source) {
		return nil, ErrRootEffectivity
	}
	mapping, err := newR04FieldMapping(prior.codec)
	if err != nil {
		return nil, err
	}
	return &nativeRootFenceReader{prior: prior, header: header, mapping: mapping, source: source}, nil
}

func (r *nativeRootFenceReader) IsInterfaceNil() bool { return r == nil }

func (r *nativeRootFenceReader) context() (nativeRootReadContext, error) {
	if r == nil || r.prior == nil || r.header == nil || check.IfNil(r.source) {
		return nativeRootReadContext{}, ErrRootEffectivity
	}
	identity, shard := r.header.HeaderIdentity()
	prior, err := r.prior.withPriorSystemTrieMode(r.header, true, func(state.DataTrieTracker) error { return nil })
	if err != nil || r.prior.recheckNativePrior(r.header, prior) != nil {
		return nativeRootReadContext{}, ErrRootEffectivity
	}
	return nativeRootReadContext{shard: shard, executing: bytes.Clone(identity), predecessor: prior.predecessor, root: prior.root}, nil
}

func (r *nativeRootFenceReader) read(context nativeRootReadContext, lineage RootLineage) (RootLocalEffectivityRead, error) {
	var none RootLocalEffectivityRead
	if !lineage.valid() {
		return none, ErrRootEffectivity
	}
	var selection nativeRootSelection
	err := verifyReadOnlyNativeState([]state.AccountsAdapter{r.prior.codec.state.accounts}, func() error {
		var e error
		selection, e = r.source.selectVerifiedRoot(context.clone(), lineage)
		return e
	}, ErrRootEffectivity)
	if err != nil {
		return none, errors.Join(ErrRootEffectivity, err)
	}
	current, err := r.mapping.version(selection.version)
	if err != nil || current.ref.lineage != lineage || len(selection.fenceKey) > r.mapping.codec.maxBytes ||
		!bytes.HasPrefix(selection.fenceKey, []byte(core.ProtectedKeyPrefix)) ||
		bytes.Equal(selection.fenceKey, current.versionKey) || bytes.Equal(selection.fenceKey, current.identityKey) || bytes.Equal(selection.fenceKey, current.currentKey) {
		return none, ErrRootEffectivity
	}
	read := RootEffectivityRead{Lineage: lineage, Current: current.ref.version}
	var fence []byte
	if selection.progress == nil {
		if selection.transition != nil || selection.localActive {
			return none, ErrRootEffectivity
		}
		fence, err = r.mapping.initial(current.ref)
		read.Kind = RootFenceProvenAbsent
	} else {
		p := selection.progress
		tr := selection.transition
		if tr == nil || p.Validate() != nil || p.Lineage != lineage || !p.Current.equal(current.ref.version) ||
			!bytes.Equal(p.TransitionID, tr.transition) || tr.old.lineage != lineage ||
			!p.Old.equal(tr.old.version) || !p.Target.equal(tr.target.version) ||
			!bytes.Equal(tr.old.setID, current.ref.setID) || !bytes.Equal(tr.target.setID, current.ref.setID) {
			return none, ErrRootEffectivity
		}
		// The selected successor body must name the exact transition predecessor,
		// and the local fence must concord with the retained phase and ACKs.
		if err = verifyNativeRootLocalProgress(context.shard, selection); err != nil {
			return none, err
		}
		fence, err = r.mapping.fence(*tr, selection.localActive)
		read.Kind = RootFenceTransition
		copyProgress := *p
		copyProgress.TransitionID = bytes.Clone(p.TransitionID)
		copyProgress.Old.Hash = bytes.Clone(p.Old.Hash)
		copyProgress.Target.Hash = bytes.Clone(p.Target.Hash)
		copyProgress.Current.Hash = bytes.Clone(p.Current.Hash)
		copyProgress.FenceACK = append([]uint32(nil), p.FenceACK...)
		copyProgress.TargetReadyACK = append([]uint32(nil), p.TargetReadyACK...)
		copyProgress.CurrentACK = append([]uint32(nil), p.CurrentACK...)
		copyProgress.ClearACK = append([]uint32(nil), p.ClearACK...)
		read.Transition = &copyProgress
	}
	if err != nil {
		return none, err
	}
	// Compare exact approved body and pointer plus explicit local record.
	// Missing/unreadable values are not absence. No writes or repairs occur.
	// P1/229 §3.2: the immutable identity index maps the exact
	// (lineage,set,version) to the root-version hash. Both identity and
	// body must resolve; pointer+body alone cannot establish uniqueness.
	items := [][2][]byte{{current.versionKey, current.body}, {current.identityKey, current.ref.version.Hash}, {current.currentKey, current.currentValue}, {selection.fenceKey, fence}}
	compare := func(retrieve func([]byte) ([]byte, uint32, error)) error {
		for _, item := range items {
			value, _, e := retrieve(item[0])
			if e != nil || len(value) == 0 || !bytes.Equal(value, item[1]) {
				return ErrRootEffectivity
			}
		}
		return nil
	}
	actual, err := r.prior.withPriorSystemTrieMode(r.header, true, func(tracker state.DataTrieTracker) error {
		return compare(tracker.RetrieveValue)
	})
	if err != nil || !bytes.Equal(actual.predecessor, context.predecessor) || !bytes.Equal(actual.root, context.root) ||
		r.prior.recheckNativePrior(r.header, actual) != nil {
		return none, ErrRootEffectivity
	}
	// A prior-root observation is not enough when a canonical import in
	// the evaluated block has changed these items. Require concordance with
	// the same original live store as well. New same-block application
	// remains unavailable until the owning canonical promotion reader can
	// establish it; no stale prior fallback or arbitrary live-root proof.
	err = verifyReadOnlyNativeState([]state.AccountsAdapter{r.prior.codec.state.accounts}, func() error {
		account, e := r.prior.codec.state.systemAccount()
		if e != nil {
			return e
		}
		return compare(account.RetrieveValue)
	}, ErrRootEffectivity)
	if err != nil || r.prior.recheckNativePrior(r.header, actual) != nil {
		return none, ErrRootEffectivity
	}
	return RootLocalEffectivityRead{Shard: context.shard, Read: read, LocalActive: selection.localActive}, nil
}

// verifyNativeRootLocalProgress is a consistency check on the already
// validated typed transition selection. It grants no ACK credit: the source
// still has to authenticate all retained facts.
func verifyNativeRootLocalProgress(shard uint32, selection nativeRootSelection) error {
	p, tr := selection.progress, selection.transition
	if p.Current.equal(p.Target) && (selection.version.predecessor == nil ||
		!selection.version.predecessor.equal(tr.old)) {
		return ErrRootEffectivity
	}
	if shard == core.MetachainShardId {
		if selection.localActive != p.Active {
			return ErrRootEffectivity
		}
		return nil
	}
	if shard >= p.Shards {
		return ErrRootEffectivity
	}
	switch p.Phase {
	case RootFenceDisseminating:
		if !selection.localActive && slices.Contains(p.FenceACK, shard) {
			return ErrRootEffectivity
		}
	case RootFenceTargetReadiness, RootFenceCurrentConvergence:
		if !selection.localActive {
			return ErrRootEffectivity
		}
	case RootFenceClearConvergence:
		if selection.localActive && slices.Contains(p.ClearACK, shard) {
			return ErrRootEffectivity
		}
	case RootFenceTerminal:
		if selection.localActive {
			return ErrRootEffectivity
		}
	}
	return nil
}

func (r *nativeRootFenceReader) ReadVerifiedLocalRootEffectivity(shard uint32, lineage RootLineage) (RootLocalEffectivityRead, error) {
	context, err := r.context()
	if err != nil || shard == core.MetachainShardId || context.shard != shard {
		return RootLocalEffectivityRead{}, ErrRootEffectivity
	}
	return r.read(context, lineage)
}

func (r *nativeRootFenceReader) ReadVerifiedRootEffectivity(token []byte, epoch uint64, cebHash []byte) (RootEffectivitySnapshot, error) {
	var none RootEffectivitySnapshot
	if len(token) == 0 || epoch == 0 || len(cebHash) == 0 {
		return none, ErrRootEffectivity
	}
	context, err := r.context()
	if err != nil {
		return none, err
	}
	var required []RootLineage
	err = verifyReadOnlyNativeState([]state.AccountsAdapter{r.prior.codec.state.accounts}, func() error {
		var e error
		required, e = r.source.selectVerifiedRootLineages(context.clone(), bytes.Clone(token), epoch, bytes.Clone(cebHash))
		return e
	}, ErrRootEffectivity)
	if err != nil || required == nil || len(required) > 3 {
		return none, ErrRootEffectivity
	}
	out := RootEffectivitySnapshot{Token: bytes.Clone(token), Epoch: epoch, CEBHash: bytes.Clone(cebHash), Required: append([]RootLineage{}, required...), Reads: make([]RootEffectivityRead, 0, len(required))}
	seen := make(map[RootLineage]bool, len(required))
	for _, lineage := range out.Required {
		if seen[lineage] {
			return none, ErrRootEffectivity
		}
		seen[lineage] = true
		local, e := r.read(context, lineage)
		if e != nil || local.LocalActive {
			return none, ErrRootEffectivity
		}
		out.Reads = append(out.Reads, local.Read)
	}
	after, err := r.context()
	if err != nil || !bytes.Equal(context.executing, after.executing) || !bytes.Equal(context.predecessor, after.predecessor) || !bytes.Equal(context.root, after.root) {
		return none, ErrRootEffectivity
	}
	return out, nil
}

var _ RootEffectivityReader = (*nativeRootFenceReader)(nil)
var _ RootLocalEffectivityReader = (*nativeRootFenceReader)(nil)
