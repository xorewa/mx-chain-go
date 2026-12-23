package processing

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// holderOriginalHistory is one bounded observation of the existing native
// selected result path and the original system-account trie. No independent
// history index or receipt is installed. A missing old trie node fails closed.
type holderOriginalHistory struct {
	selected  d01HistorySelection
	states    []drwa.NativeD01SelectedState // newest committed result to genesis
	records   []drwa.NativeHolderHistoricalRecord
	read      drwa.NativeHolderSuccessRead
	authority drwa.NativeHolderOriginAuthority
}

func (e *drwaFinalityEvidence) holderHistoryReady() bool {
	return e != nil && e.history != nil && e.retention != nil && e.holderSuccessWorkset != nil &&
		e.holderHistoryData != nil && e.holderAuthorityData != nil && e.holderCandidateData != nil &&
		e.holderCurrentPromotion != nil &&
		!check.IfNil(e.holderTime) && e.history.shard != core.MetachainShardId
}

func (e *drwaFinalityEvidence) selectedHolderHistory(header *drwa.HeaderTimeContext, parent, root []byte) (d01HistorySelection, error) {
	var none d01HistorySelection
	if !e.holderHistoryReady() || header == nil {
		return none, drwa.ErrFinalityImport
	}
	h := e.history
	prior, selected, selectedRoot := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if check.IfNil(prior) || (parent != nil && !bytes.Equal(parent, selected)) ||
		(root != nil && !bytes.Equal(root, selectedRoot)) {
		// parent and root were observed from this node's same last executed
		// tuple in this invocation (S3).
		return none, vm.DRWAContextChanged(drwa.ErrFinalityImport)
	}
	identity := h.deployment()
	if identity == nil {
		return none, vm.DRWAConfigFault("INITIAL plane deployment identity", drwa.ErrFinalityImport)
	}
	return e.selectD01History(header, drwa.HolderAppliedPlaneBinding{Shard: h.shard,
		Predecessor: bytes.Clone(selected), PredecessorRoot: bytes.Clone(selectedRoot), NetworkDomain: identity.Domain()})
}

func sameHolderHistoricalRecord(a, b drwa.NativeHolderHistoricalRecord) bool {
	return bytes.Equal(a.Encoded, b.Encoded)
}

func sameHolderHead(record drwa.NativeHolderHistoricalRecord, head drwa.NativeHolderCanonicalHead) bool {
	return len(record.Encoded) != 0 && bytes.Equal(record.Version, head.Version) &&
		bytes.Equal(record.Commitment, head.Commitment) && bytes.Equal(record.Origin, head.Origin)
}

func (e *drwaFinalityEvidence) recheckHolderSelection(header *drwa.HeaderTimeContext, selected d01HistorySelection) error {
	if selected.recheck(header) != nil {
		// The selection was taken from this node's execution context in
		// this invocation; a change now is this node's own (S3).
		return vm.DRWAContextChanged(drwa.ErrFinalityImport)
	}
	if _, err := e.selectD01History(header, drwa.HolderAppliedPlaneBinding{
		Shard: selected.binding.Shard, Predecessor: selected.binding.Predecessor,
		PredecessorRoot: selected.binding.Root, NetworkDomain: selected.binding.Domain,
	}); err != nil {
		// This same local selection passed before the detached workset read.
		// A change now is this node's context; retain a local or pending cause.
		return vm.DRWAKeepClass(err, vm.DRWAContextChanged(drwa.ErrFinalityImport))
	}
	if err := e.acceptedNativeGenesis(e.history, selected.binding); err != nil {
		return vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	return e.recheckSelectedNativeHistoryParent(e.history, selected.binding)
}

func (e *drwaFinalityEvidence) readHolderOriginalHistory(header *drwa.HeaderTimeContext, key, parent, root []byte) (holderOriginalHistory, error) {
	var none holderOriginalHistory
	selected, err := e.selectedHolderHistory(header, parent, root)
	if err != nil || len(key) == 0 {
		return none, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	states, remaining, err := e.ReadNativeD01SelectedStates(header, drwa.HolderAppliedPlaneBinding{
		Shard: selected.binding.Shard, Predecessor: selected.binding.Predecessor,
		PredecessorRoot: selected.binding.Root, NetworkDomain: selected.binding.Domain,
	})
	if err != nil {
		// D01 mode classified the walk's causes at their source.
		return none, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if len(states) == 0 || !states[len(states)-1].Genesis || remaining <= 0 {
		return none, drwa.ErrFinalityImport
	}
	out := holderOriginalHistory{selected: selected, states: states, records: make([]drwa.NativeHolderHistoricalRecord, len(states))}
	// EXT-6: the native walk above is charged to the native read budget;
	// the DRWA historical data reads keep their own AggregateBytes allowance.
	allowance := e.history.maxBytes
	index := make(map[string]int, len(states))
	for i, state := range states {
		_, repeated := index[string(state.Header)]
		if len(state.Header) != e.hasher.Size() || len(state.Root) != e.hasher.Size() || repeated {
			return none, drwa.ErrFinalityImport
		}
		index[string(state.Header)] = i + 1
		record, used, readErr := e.holderHistoryData(bytes.Clone(state.Root), bytes.Clone(key), state.Genesis || !state.Active, allowance)
		if readErr != nil {
			return none, vm.DRWAKeepClass(readErr, drwa.ErrFinalityImport)
		}
		if used < 0 || used > allowance {
			return none, drwa.ErrFinalityImport
		}
		allowance -= used
		out.records[i] = record
	}
	if len(out.records[len(out.records)-1].Encoded) != 0 {
		return none, drwa.ErrFinalityImport
	}
	var previous drwa.NativeHolderHistoricalRecord
	for i := len(states) - 2; i >= 0; i-- {
		current := out.records[i]
		if sameHolderHistoricalRecord(current, previous) {
			continue
		}
		if !states[i].V3 || !states[i].Active || len(current.Encoded) == 0 || len(current.Version) != 8 || len(current.Commitment) != e.hasher.Size() ||
			len(current.Origin) != e.hasher.Size() || len(current.Predecessor) != len(previous.Commitment) ||
			!bytes.Equal(current.Predecessor, previous.Commitment) {
			return none, drwa.ErrFinalityImport
		}
		version := binary.BigEndian.Uint64(current.Version)
		if version == 0 || (len(previous.Encoded) == 0 && version != 1) ||
			(len(previous.Encoded) != 0 && (version != binary.BigEndian.Uint64(previous.Version)+1 || version <= 1)) {
			return none, drwa.ErrFinalityImport
		}
		at := index[string(current.Origin)] - 1
		if at <= i || at >= len(states) || at < 0 || allowance <= 0 || !states[at].V3 || !states[at].Active {
			return none, drwa.ErrFinalityImport
		}
		head := drwa.NativeHolderCanonicalHead{Version: bytes.Clone(current.Version), Commitment: bytes.Clone(current.Commitment), Origin: bytes.Clone(current.Origin)}
		read, used, readErr := e.holderSuccessWorkset(bytes.Clone(states[at].Root), bytes.Clone(key), head, allowance)
		if readErr != nil {
			return none, vm.DRWAKeepClass(readErr, drwa.ErrFinalityImport)
		}
		if used <= 0 || used > allowance {
			return none, drwa.ErrFinalityImport
		}
		allowance -= used
		authority, readErr := e.holderAuthorityData(bytes.Clone(key), current, read)
		if readErr != nil {
			return none, vm.DRWAKeepClass(readErr, drwa.ErrFinalityImport)
		}
		out.read, out.authority = read, authority
		previous = current
	}
	if err = e.recheckHolderSelection(header, selected); err != nil {
		return none, err
	}
	return out, nil
}

func (e *drwaFinalityEvidence) VerifyFirstHolderRecord(header *drwa.HeaderTimeContext, key, parent, root []byte) error {
	read, err := e.readHolderOriginalHistory(header, key, parent, root)
	if err != nil {
		return vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if len(read.records[0].Encoded) != 0 {
		return drwa.ErrFinalityImport
	}
	return nil
}

func (e *drwaFinalityEvidence) RetainedHolderRecord(header *drwa.HeaderTimeContext, key, parent, root []byte) (drwa.NativeHolderCanonicalHead, error) {
	read, err := e.readHolderOriginalHistory(header, key, parent, root)
	if err != nil {
		return drwa.NativeHolderCanonicalHead{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if len(read.records[0].Encoded) == 0 {
		return drwa.NativeHolderCanonicalHead{}, drwa.ErrFinalityImport
	}
	last := read.records[0]
	return drwa.NativeHolderCanonicalHead{Version: bytes.Clone(last.Version), Commitment: bytes.Clone(last.Commitment), Origin: bytes.Clone(last.Origin)}, nil
}

func (e *drwaFinalityEvidence) ReadHolderSuccessAssociation(header *drwa.HeaderTimeContext, key []byte, head drwa.NativeHolderCanonicalHead) (drwa.NativeHolderSuccessRead, error) {
	read, err := e.readHolderOriginalHistory(header, key, nil, nil)
	if err != nil {
		return drwa.NativeHolderSuccessRead{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if sameHolderHead(read.records[0], head) && len(read.read.Association) != 0 {
		return read.read, nil
	}
	if err = e.holderCurrentPromotion(header, bytes.Clone(key), head); err != nil {
		return drwa.NativeHolderSuccessRead{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	workset, err := e.holderSelectedOriginWorkset(header, key, head, nil)
	if err != nil {
		return drwa.NativeHolderSuccessRead{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if err = e.holderCurrentPromotion(header, bytes.Clone(key), head); err != nil {
		// The same promotion check passed above in this invocation (S3).
		return drwa.NativeHolderSuccessRead{}, vm.DRWAContextChanged(err)
	}
	return workset, nil
}

func (e *drwaFinalityEvidence) HolderDecisionOriginAuthority(header *drwa.HeaderTimeContext, key []byte, head drwa.NativeHolderCanonicalHead) (drwa.NativeHolderOriginAuthority, error) {
	if !bytes.HasPrefix(key, []byte(drwa.HolderDecisionKeyPrefix)) {
		return drwa.NativeHolderOriginAuthority{}, drwa.ErrFinalityImport
	}
	read, err := e.readHolderOriginalHistory(header, key, nil, nil)
	if err != nil {
		return drwa.NativeHolderOriginAuthority{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if sameHolderHead(read.records[0], head) && len(read.read.Association) != 0 {
		return read.authority, nil
	}
	if err = e.holderCurrentPromotion(header, bytes.Clone(key), head); err != nil {
		return drwa.NativeHolderOriginAuthority{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	workset, err := e.holderSelectedOriginWorkset(header, key, head, nil)
	if err != nil {
		return drwa.NativeHolderOriginAuthority{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	// This method belongs to decision keys. The original workset already
	// checked the exact target; the pure decoder rebinds its authority to the
	// current promoted commitment instead of a mutable physical head.
	authority, err := e.holderAuthorityData(bytes.Clone(key), drwa.NativeHolderHistoricalRecord{
		Encoded: bytes.Clone(workset.DecisionEnvelope), Commitment: bytes.Clone(head.Commitment), Origin: bytes.Clone(head.Origin),
	}, workset)
	if err != nil {
		return drwa.NativeHolderOriginAuthority{}, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if err = e.holderCurrentPromotion(header, bytes.Clone(key), head); err != nil {
		// The same promotion check passed above in this invocation (S3).
		return drwa.NativeHolderOriginAuthority{}, vm.DRWAContextChanged(err)
	}
	return authority, nil
}

func (e *drwaFinalityEvidence) holderSelectedOriginWorkset(header *drwa.HeaderTimeContext, key []byte,
	head drwa.NativeHolderCanonicalHead, root []byte) (drwa.NativeHolderSuccessRead, error) {
	var none drwa.NativeHolderSuccessRead
	if !e.holderHistoryReady() || header == nil || (root != nil && len(root) != e.hasher.Size()) {
		return none, drwa.ErrFinalityImport
	}
	selected, err := e.selectedHolderHistory(header, nil, nil)
	if err != nil {
		return none, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	states, remaining, err := e.ReadNativeD01SelectedStates(header, drwa.HolderAppliedPlaneBinding{
		Shard: selected.binding.Shard, Predecessor: selected.binding.Predecessor,
		PredecessorRoot: selected.binding.Root, NetworkDomain: selected.binding.Domain,
	})
	if err != nil {
		return none, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if remaining <= 0 {
		return none, drwa.ErrFinalityImport
	}
	var found bool
	for _, state := range states {
		if bytes.Equal(state.Header, head.Origin) {
			if found || !state.V3 || !state.Active || (root != nil && !bytes.Equal(state.Root, root)) {
				return none, drwa.ErrFinalityImport
			}
			root = bytes.Clone(state.Root)
			found = true
		}
	}
	if !found {
		return none, drwa.ErrFinalityImport
	}
	// EXT-6: the workset keeps its own AggregateBytes allowance; the native
	// walk above is charged to the native read budget.
	allowance := e.history.maxBytes
	read, used, err := e.holderSuccessWorkset(bytes.Clone(root), bytes.Clone(key), head, allowance)
	if err != nil {
		return none, vm.DRWAKeepClass(err, drwa.ErrFinalityImport)
	}
	if used <= 0 || used > allowance {
		return none, drwa.ErrFinalityImport
	}
	if err = e.recheckHolderSelection(header, selected); err != nil {
		return none, err
	}
	return read, nil
}

func (e *drwaFinalityEvidence) holderOriginalPromotion(key []byte, head drwa.NativeHolderCanonicalHead, root, evidence []byte) (drwa.NativeHolderSuccessRead, error) {
	if !e.holderHistoryReady() || len(evidence) != e.hasher.Size() || len(root) != e.hasher.Size() {
		return drwa.NativeHolderSuccessRead{}, drwa.ErrFinalityImport
	}
	header, err := e.holderTime.EvaluatedHeaderTimeContext()
	if err != nil || header == nil {
		return drwa.NativeHolderSuccessRead{}, drwa.ErrFinalityImport
	}
	return e.holderSelectedOriginWorkset(header, key, head, root)
}

func (e *drwaFinalityEvidence) ReadHolderSuccessPromotion(key []byte, head drwa.NativeHolderCanonicalHead, root, evidence []byte) (drwa.NativeHolderSuccessRead, error) {
	return e.holderOriginalPromotion(key, head, root, evidence)
}

func (e *drwaFinalityEvidence) VerifyHolderPromotion(key []byte, version uint64, predecessor, body, origin, evidence []byte) error {
	if !e.holderHistoryReady() {
		return drwa.ErrFinalityImport
	}
	candidate, err := e.holderCandidateData(bytes.Clone(key), version, bytes.Clone(predecessor), bytes.Clone(body), bytes.Clone(origin))
	if err != nil {
		return drwa.ErrFinalityImport
	}
	header, err := e.holderTime.EvaluatedHeaderTimeContext()
	if err != nil || header == nil {
		return drwa.ErrFinalityImport
	}
	selected, err := e.selectedHolderHistory(header, nil, nil)
	if err != nil {
		return drwa.ErrFinalityImport
	}
	states, _, err := e.ReadNativeD01SelectedStates(header, drwa.HolderAppliedPlaneBinding{
		Shard: selected.binding.Shard, Predecessor: selected.binding.Predecessor,
		PredecessorRoot: selected.binding.Root, NetworkDomain: selected.binding.Domain,
	})
	if err != nil {
		return drwa.ErrFinalityImport
	}
	for _, state := range states {
		if bytes.Equal(state.Header, origin) {
			read, readErr := e.holderOriginalPromotion(key, drwa.NativeHolderCanonicalHead{
				Version: candidate.Version, Commitment: candidate.Commitment, Origin: candidate.Origin,
			}, state.Root, evidence)
			if readErr != nil {
				return readErr
			}
			if _, readErr = e.holderAuthorityData(key, candidate, read); readErr != nil {
				return drwa.ErrFinalityImport
			}
			return nil
		}
	}
	return drwa.ErrFinalityImport
}

var _ drwa.NativeHolderSuccessHistorySource = (*drwaFinalityEvidence)(nil)
