package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/state"
)

// NativeRootCommittedHistory reads only the original importer's authenticated
// execution-parent trie. The key is an independently selected physical
// allocation; nil leaves the factory-installed reader closed. No caller may
// nominate a root, selected record or historical block.
type NativeRootCommittedHistory struct {
	prior   *holderPriorReader
	time    headertime.HeaderTimeSource
	key     []byte
	lineage RootLineage
}

func NewNativeRootCommittedHistoryForFinality(finality *FinalityImport, time headertime.HeaderTimeSource,
	historyKey []byte, selectedLineage ...RootLineage) (*NativeRootCommittedHistory, error) {
	if finality == nil || len(historyKey) != 0 && check.IfNil(time) || len(selectedLineage) > 1 {
		return nil, ErrRootEffectivity
	}
	var lineage RootLineage
	if len(selectedLineage) == 1 {
		lineage = selectedLineage[0]
		if len(historyKey) == 0 && lineage != 0 || len(historyKey) != 0 && !lineage.valid() {
			return nil, ErrRootEffectivity
		}
	}
	prior := finality.holderPrior
	if finality.args.SelfShardID == core.MetachainShardId {
		prior = finality.metaControlPrior
	}
	if len(historyKey) == 0 {
		// Factory installation before an independently admitted physical
		// allocation is real but unbound: every read refuses.
		return &NativeRootCommittedHistory{prior: prior, time: time}, nil
	}
	if prior == nil || prior.shard != finality.args.SelfShardID || prior.codec == nil || prior.codec.state == nil ||
		!sameRootNativeOwner(prior.codec.state.accounts, finality.args.Accounts) {
		return nil, ErrRootEffectivity
	}
	if len(historyKey) != 0 && (len(historyKey) > prior.codec.maxBytes ||
		!bytes.HasPrefix(historyKey, []byte(core.ProtectedKeyPrefix))) {
		return nil, ErrRootEffectivity
	}
	return &NativeRootCommittedHistory{prior: prior, time: time, key: bytes.Clone(historyKey), lineage: lineage}, nil
}

func (h *NativeRootCommittedHistory) IsInterfaceNil() bool { return h == nil }

// HasNativeSelectedParent reports whether this factory owner has the original
// native execution-parent reader. A synthetic construction without that
// reader retains only the fail-closed history slot.
func (h *NativeRootCommittedHistory) HasNativeSelectedParent() bool {
	return h != nil && h.prior != nil && h.time != nil
}

// HasSelectedHistoryKey reports whether construction received a physical key.
// It does not certify authentic source provenance or that any history is
// committed at the selected parent.
func (h *NativeRootCommittedHistory) HasSelectedHistoryKey() bool {
	return h != nil && len(h.key) != 0
}

func (h *NativeRootCommittedHistory) selectedParent(c RootNativeSelectedContext) (*HeaderTimeContext, error) {
	if h == nil || h.prior == nil || h.time == nil || len(h.key) == 0 {
		return nil, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending)
	}
	header, err := h.time.EvaluatedHeaderTimeContext()
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if header == nil {
		return nil, ErrRootEffectivity
	}
	actual, err := selectedNativeRootContext(h.prior, header)
	if err != nil || c.Shard != actual.shard || !bytes.Equal(c.Executing, actual.executing) ||
		!bytes.Equal(c.Predecessor, actual.predecessor) || !bytes.Equal(c.Root, actual.root) {
		return nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return header, nil
}

func rootNativeFrame(codec *registrationRecords, raw []byte, minimum, maximum int) ([][]byte, error) {
	if len(raw) == 0 || len(raw) > codec.maxBytes {
		return nil, ErrRootEffectivity
	}
	var envelope batch.Batch
	if err := codec.marshaller.Unmarshal(&envelope, raw); err != nil {
		return nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if len(envelope.Data) < minimum || len(envelope.Data) > maximum {
		return nil, ErrRootEffectivity
	}
	fields, err := codec.unframeBatch(true, raw, len(envelope.Data))
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return fields, nil
}

func rootNativeDraft(codec *registrationRecords, raw []byte) (r04VersionDraft, error) {
	var none r04VersionDraft
	f, err := codec.unframeBatch(true, raw, 11)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if !bytes.Equal(f[0], []byte("DRWA/TECHNICAL_ROOT_VERSION/v1")) || len(f[1]) != 1 ||
		len(f[3]) != 8 || !bytes.Equal(f[4], []byte("ED25519_M_OF_N")) || len(f[5]) != 8 {
		return none, ErrRootEffectivity
	}
	lineage := RootLineage(f[1][0])
	count, _, _, err := r04Geometry(lineage)
	if err != nil {
		return none, err
	}
	roster, err := codec.unframeBatch(true, f[6], count)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	d := r04VersionDraft{lineage: lineage, setID: bytes.Clone(f[2]), version: binary.BigEndian.Uint64(f[3]),
		threshold: binary.BigEndian.Uint64(f[5]), policyRef: bytes.Clone(f[10])}
	for _, item := range roster {
		member, e := codec.unframeBatch(true, item, 2)
		if e != nil {
			return none, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if len(member[1]) != 1 {
			return none, ErrRootEffectivity
		}
		d.members = append(d.members, r04Member{identity: bytes.Clone(member[0]), designation: member[1][0]})
	}
	purposes, err := rootNativeFrame(codec, f[7], 1, codec.maxBytes/2)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	for _, purpose := range purposes {
		d.purposes = append(d.purposes, bytes.Clone(purpose))
	}
	if len(f[8]) != 0 || len(f[9]) != 0 {
		if len(f[8]) != 8 || len(f[9]) != codec.hasher.Size() {
			return none, ErrRootEffectivity
		}
		d.predecessor = &r04Reference{lineage: lineage, setID: bytes.Clone(f[2]),
			version: RootAuthorityVersion{Version: binary.BigEndian.Uint64(f[8]), Hash: bytes.Clone(f[9])}}
	}
	encoded, err := (&r04FieldMapping{codec: codec}).version(d)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if !bytes.Equal(encoded.body, raw) {
		return none, ErrRootEffectivity
	}
	return d, nil
}

func rootNativeDecodeSelection(codec *registrationRecords, raw []byte) (RootSelectedRecord, error) {
	var none RootSelectedRecord
	f, err := rootNativeFrame(codec, raw, 26, 25+maxCarrierLegs)
	if err != nil {
		return none, err
	}
	old, err := rootNativeDraft(codec, f[0])
	if err != nil {
		return none, err
	}
	target, err := rootNativeDraft(codec, f[1])
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if len(f[2]) != codec.hasher.Size() {
		return none, ErrRootEffectivity
	}
	r := RootSelectedRecord{Old: old, Target: target, TransitionID: bytes.Clone(f[2]), PriorFence: bytes.Clone(f[3]),
		Keys: RootNativeKeys{bytes.Clone(f[4]), bytes.Clone(f[5]), bytes.Clone(f[6]), bytes.Clone(f[7]),
			bytes.Clone(f[8]), bytes.Clone(f[9]), bytes.Clone(f[10])}}
	for i := range r.PhaseBindings {
		r.PhaseBindings[i], r.CreditKeys[i] = bytes.Clone(f[11+i]), bytes.Clone(f[15+i])
	}
	for _, item := range f[19 : len(f)-6] {
		if len(item) != 4 {
			return none, ErrRootEffectivity
		}
		r.Shards = append(r.Shards, binary.BigEndian.Uint32(item))
	}
	limits := []*uint64{&r.Bounds.recordBytes, &r.Bounds.keyBytes, &r.Bounds.records,
		&r.Bounds.retainedBytes, &r.Bounds.proofBytes, &r.Bounds.proofCount}
	for i, limit := range limits {
		if len(f[len(f)-6+i]) != 8 {
			return none, ErrRootEffectivity
		}
		*limit = binary.BigEndian.Uint64(f[len(f)-6+i])
	}
	if r.Bounds.recordBytes == 0 || r.Bounds.recordBytes > uint64(codec.maxBytes) ||
		r.Bounds.keyBytes == 0 || r.Bounds.records == 0 || r.Bounds.retainedBytes == 0 ||
		r.Bounds.proofBytes == 0 || r.Bounds.proofCount == 0 {
		return none, ErrRootEffectivity
	}
	oldFields, oldErr := (&r04FieldMapping{codec: codec}).version(old)
	targetFields, targetErr := (&r04FieldMapping{codec: codec}).version(target)
	if oldErr != nil || targetErr != nil {
		return none, keepNodeLocalFault(errors.Join(oldErr, targetErr), ErrRootEffectivity)
	}
	if !targetFields.ref.successorOf(oldFields.ref) ||
		len(r.Shards) == 0 || len(r.Shards) > maxCarrierLegs {
		return none, ErrRootEffectivity
	}
	for i, shard := range r.Shards {
		if shard != uint32(i) {
			return none, ErrRootEffectivity
		}
	}
	seen := make(map[string]bool)
	for _, key := range r.keys() {
		if len(key) == 0 || len(key) > codec.maxBytes || uint64(len(key)) > r.Bounds.keyBytes ||
			!bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) || seen[string(key)] {
			return none, ErrRootEffectivity
		}
		seen[string(key)] = true
	}
	for i, binding := range r.PhaseBindings {
		if len(binding) == 0 || len(binding) > codec.maxBytes || seen[string(binding)] {
			return none, ErrRootEffectivity
		}
		seen[string(binding)] = true
		key := r.CreditKeys[i]
		if len(key) != 0 {
			if len(key) > codec.maxBytes || uint64(len(key)) > r.Bounds.keyBytes ||
				!bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) || seen[string(key)] {
				return none, ErrRootEffectivity
			}
			seen[string(key)] = true
		}
	}
	return r, nil
}

type rootNativeCommittedObservation struct {
	selected    RootSelectedRecord
	selection   []byte
	phase       RootFencePhase
	progress    *RootTransitionProgress
	commitments [4][]byte
}

func rootNativeVerifyCompletedCredits(codec *registrationRecords, tracker state.DataTrieTracker,
	read rootNativeCommittedObservation) error {
	if read.progress == nil {
		return nil
	}
	r := read.selected
	digest := codec.hasher.Compute(string(read.selection))
	for phase := RootFenceDisseminating; phase < read.phase; phase++ {
		i := int(phase - RootFenceDisseminating)
		key := r.CreditKeys[i]
		if len(key) == 0 {
			return ErrRootEffectivity
		}
		raw, _, err := tracker.RetrieveValue(key)
		if err != nil {
			return keepNodeLocalFault(err, ErrRootEffectivity)
		} else if len(raw) == 0 {
			return ErrRootEffectivity
		}
		f, err := codec.unframeBatch(true, raw, 3+len(r.Shards))
		if err != nil {
			return keepNodeLocalFault(err, ErrRootEffectivity)
		}
		if !bytes.Equal(f[0], digest) || !bytes.Equal(f[1], r.PhaseBindings[i]) ||
			len(f[2]) != (len(r.Shards)+7)/8 ||
			!bytes.Equal(codec.hasher.Compute(string(raw)), read.commitments[i]) {
			return ErrRootEffectivity
		}
		seenOrigins := make(map[string]bool, len(r.Shards))
		for shard := range r.Shards {
			if f[2][shard/8]&(1<<uint(shard%8)) == 0 || len(f[3+shard]) != codec.hasher.Size() {
				return ErrRootEffectivity
			}
			if seenOrigins[string(f[3+shard])] {
				return ErrRootEffectivity
			}
			seenOrigins[string(f[3+shard])] = true
		}
		for shard := len(r.Shards); shard < len(f[2])*8; shard++ {
			if f[2][shard/8]&(1<<uint(shard%8)) != 0 {
				return ErrRootEffectivity
			}
		}
	}
	return nil
}

func rootNativeTrieValue(tracker state.DataTrieTracker, key, expected []byte) error {
	value, _, err := tracker.RetrieveValue(key)
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	} else if !bytes.Equal(value, expected) {
		return ErrRootEffectivity
	}
	return nil
}

func (h *NativeRootCommittedHistory) verifyNativeRecords(header *HeaderTimeContext, read rootNativeCommittedObservation) error {
	codec := h.prior.codec
	r := read.selected
	mapping := &r04FieldMapping{codec: codec}
	old, e1 := mapping.version(r.Old)
	target, e2 := mapping.version(r.Target)
	if e1 != nil || e2 != nil {
		return keepNodeLocalFault(errors.Join(e1, e2), ErrRootEffectivity)
	}
	transition := r04TransitionFields{transition: r.TransitionID, old: old.ref, target: target.ref}
	initial, e1 := mapping.initial(old.ref)
	if old.ref.version.Version > 1 {
		if r.Old.predecessor == nil {
			return ErrRootEffectivity
		}
		priorRef, priorErr := mapping.reference(*r.Old.predecessor)
		oldRef, oldErr := mapping.reference(old.ref)
		priorFields, frameErr := codec.unframeBatch(true, r.PriorFence, 6)
		if priorErr != nil || oldErr != nil || frameErr != nil {
			return keepNodeLocalFault(errors.Join(priorErr, oldErr, frameErr), ErrRootEffectivity)
		}
		if !bytes.Equal(priorFields[0], []byte("DRWA/TECHNICAL_ROOT_FENCE/v1")) ||
			!bytes.Equal(priorFields[1], []byte{byte(old.ref.lineage)}) ||
			len(priorFields[2]) != codec.hasher.Size() ||
			!bytes.Equal(priorFields[3], priorRef) || !bytes.Equal(priorFields[4], oldRef) ||
			!bytes.Equal(priorFields[5], []byte{0}) {
			return ErrRootEffectivity
		}
		initial, e1 = r.PriorFence, nil
	}
	active, e2 := mapping.fence(transition, true)
	clear, e3 := mapping.fence(transition, false)
	if e1 != nil || e2 != nil || e3 != nil {
		return keepNodeLocalFault(errors.Join(e1, e2, e3), ErrRootEffectivity)
	}
	if !bytes.Equal(initial, r.PriorFence) {
		return ErrRootEffectivity
	}
	current, fence := old.currentValue, initial
	var targetBody, targetHash []byte
	if read.progress != nil {
		fence = active
		if read.phase >= RootFenceTargetReadiness {
			targetBody, targetHash = target.body, target.ref.version.Hash
		}
		if read.phase >= RootFenceCurrentConvergence {
			current = target.currentValue
		}
		if read.phase >= RootFenceClearConvergence {
			fence = clear
		}
	}
	observed, err := h.prior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		for _, item := range [][2][]byte{
			{r.Keys.OldVersion, old.body}, {r.Keys.OldIdentity, old.ref.version.Hash},
			{r.Keys.TargetVersion, targetBody}, {r.Keys.TargetIdentity, targetHash},
			{r.Keys.Current, current}, {r.Keys.Fence, fence},
		} {
			if e := rootNativeTrieValue(tracker, item[0], item[1]); e != nil {
				return e
			}
		}
		return rootNativeVerifyCompletedCredits(codec, tracker, read)
	})
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if err = h.prior.recheckNativePrior(header, observed); err != nil {
		return errors.Join(ErrRootEffectivity, err)
	}
	return nil
}

func (h *NativeRootCommittedHistory) read(c RootNativeSelectedContext) (rootNativeCommittedObservation, error) {
	var none rootNativeCommittedObservation
	header, err := h.selectedParent(c)
	if err != nil {
		return none, err
	}
	var raw []byte
	observed, err := h.prior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		value, _, e := tracker.RetrieveValue(h.key)
		if e != nil || len(value) == 0 {
			return keepNodeLocalFault(e, ErrRootEffectivity)
		}
		raw = bytes.Clone(value)
		return nil
	})
	if err != nil || !bytes.Equal(observed.root, c.Root) {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if err = h.prior.recheckNativePrior(header, observed); err != nil {
		return none, errors.Join(ErrRootEffectivity, err)
	}
	codec := h.prior.codec
	f, err := rootNativeFrame(codec, raw, 2, 11)
	if err != nil {
		return none, err
	}
	var selectedBytes []byte
	if len(f) == 2 {
		if !bytes.Equal(f[0], []byte("DRWA/ROOT_SELECTED_INITIAL/v1")) {
			return none, ErrRootEffectivity
		}
		selectedBytes = f[1]
	} else if len(f) == 11 {
		selectedBytes = f[10]
		if !bytes.Equal(codec.hasher.Compute(string(selectedBytes)), f[0]) || len(f[2]) != 1 || len(f[3]) != 1 ||
			len(f[4]) != 8 || len(f[5]) != codec.hasher.Size() {
			return none, ErrRootEffectivity
		}
	} else {
		return none, ErrRootEffectivity
	}
	selected, err := rootNativeDecodeSelection(codec, selectedBytes)
	if err != nil {
		return none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if !bytes.Equal(selected.Keys.History, h.key) ||
		h.lineage != 0 && selected.Old.lineage != h.lineage {
		return none, ErrRootEffectivity
	}
	if len(f) == 11 {
		if !bytes.Equal(f[1], selected.TransitionID) || f[3][0] > 1 {
			return none, ErrRootEffectivity
		}
		p := &RootTransitionProgress{TransitionID: bytes.Clone(selected.TransitionID), Lineage: selected.Old.lineage,
			Phase: RootFencePhase(f[2][0]), Active: f[3][0] == 1, Shards: uint32(len(selected.Shards)),
			Current: RootAuthorityVersion{Version: binary.BigEndian.Uint64(f[4]), Hash: bytes.Clone(f[5])}}
		old, e1 := (&r04FieldMapping{codec: codec}).version(selected.Old)
		target, e2 := (&r04FieldMapping{codec: codec}).version(selected.Target)
		if e1 != nil || e2 != nil {
			return none, keepNodeLocalFault(errors.Join(e1, e2), ErrRootEffectivity)
		}
		p.Old, p.Target = old.ref.version, target.ref.version
		if p.Phase < RootFenceDisseminating || p.Phase > RootFenceTerminal {
			return none, ErrRootEffectivity
		}
		ack := []*[]uint32{&p.FenceACK, &p.TargetReadyACK, &p.CurrentACK, &p.ClearACK}
		for i := range ack {
			if i < int(p.Phase-RootFenceDisseminating) {
				if len(f[6+i]) != codec.hasher.Size() {
					return none, ErrRootEffectivity
				}
				none.commitments[i] = bytes.Clone(f[6+i])
				*ack[i] = append([]uint32(nil), selected.Shards...)
			} else if len(f[6+i]) != 0 {
				return none, ErrRootEffectivity
			}
		}
		if p.Validate() != nil {
			return none, ErrRootEffectivity
		}
		none.progress, none.phase = p, p.Phase
	}
	none.selected = selected
	none.selection = bytes.Clone(selectedBytes)
	if err = h.verifyNativeRecords(header, none); err != nil {
		return rootNativeCommittedObservation{}, err
	}
	return none, nil
}

func (h *NativeRootCommittedHistory) ReadRootSelectedAt(c RootNativeSelectedContext) (RootSelectedRecord, error) {
	read, err := h.read(c)
	if err != nil {
		return RootSelectedRecord{}, err
	}
	r := rootSelectedCopy(read.selected)
	r.CreditKeys = [4][]byte{}
	return r, nil
}

func (h *NativeRootCommittedHistory) ReadRootCreditAllocationAt(c RootNativeSelectedContext,
	selected RootSelectedRecord) (RootNativeCreditAllocation, error) {
	read, err := h.read(c)
	if err != nil {
		return RootNativeCreditAllocation{}, err
	}
	want := rootSelectedCopy(read.selected)
	keys := want.CreditKeys
	want.CreditKeys = [4][]byte{}
	if !reflect.DeepEqual(selected, want) {
		return RootNativeCreditAllocation{}, ErrRootEffectivity
	}
	return RootNativeCreditAllocation{Lineage: want.Old.lineage, TransitionID: bytes.Clone(want.TransitionID),
		PhaseBindings: want.PhaseBindings, Shards: append([]uint32(nil), want.Shards...), Keys: keys}, nil
}

func (h *NativeRootCommittedHistory) VerifyRootAuthenticityAt(c RootNativeSelectedContext, selected RootSelectedRecord) error {
	read, err := h.read(c)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(read.selected, selected) {
		return ErrRootEffectivity
	}
	return nil
}

func (h *NativeRootCommittedHistory) VerifyRootInitialAt(c RootNativeSelectedContext, selected RootSelectedRecord) error {
	read, err := h.read(c)
	if err != nil || read.progress != nil || !reflect.DeepEqual(read.selected, selected) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return nil
}
func (h *NativeRootCommittedHistory) VerifyRootStartAt(c RootNativeSelectedContext, selected RootSelectedRecord) error {
	return h.VerifyRootInitialAt(c, selected)
}
func (h *NativeRootCommittedHistory) VerifyRootTerminalAt(c RootNativeSelectedContext, selected RootSelectedRecord) error {
	read, err := h.read(c)
	if err != nil || read.progress == nil || !reflect.DeepEqual(read.selected, selected) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if read.phase == RootFenceTerminal {
		return nil
	}
	// The writer asks before recording terminality. The first three credits
	// are authenticated against retained commitments by h.read; the fourth
	// must also be complete at the selected parent. The writer separately
	// authenticates its canonical all-shard receipt before the final write.
	if read.phase != RootFenceClearConvergence {
		return ErrRootEffectivity
	}
	header, err := h.selectedParent(c)
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	codec := h.prior.codec
	index := int(RootFenceClearConvergence - RootFenceDisseminating)
	observed, err := h.prior.withPriorSystemTrieMode(header, true, func(tracker state.DataTrieTracker) error {
		raw, _, readErr := tracker.RetrieveValue(read.selected.CreditKeys[index])
		if readErr != nil {
			return keepNodeLocalFault(readErr, ErrRootEffectivity)
		} else if len(raw) == 0 {
			return ErrRootEffectivity
		}
		fields, frameErr := codec.unframeBatch(true, raw, 3+len(read.selected.Shards))
		if frameErr != nil {
			return keepNodeLocalFault(frameErr, ErrRootEffectivity)
		}
		if !bytes.Equal(fields[0], codec.hasher.Compute(string(read.selection))) ||
			!bytes.Equal(fields[1], read.selected.PhaseBindings[index]) ||
			len(fields[2]) != (len(read.selected.Shards)+7)/8 {
			return ErrRootEffectivity
		}
		seenOrigins := make(map[string]bool, len(read.selected.Shards))
		for shard := range read.selected.Shards {
			if fields[2][shard/8]&(1<<uint(shard%8)) == 0 || len(fields[3+shard]) != codec.hasher.Size() {
				return ErrRootEffectivity
			}
			if seenOrigins[string(fields[3+shard])] {
				return ErrRootEffectivity
			}
			seenOrigins[string(fields[3+shard])] = true
		}
		for shard := len(read.selected.Shards); shard < len(fields[2])*8; shard++ {
			if fields[2][shard/8]&(1<<uint(shard%8)) != 0 {
				return ErrRootEffectivity
			}
		}
		return nil
	})
	if err != nil || !bytes.Equal(observed.root, c.Root) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if err = h.prior.recheckNativePrior(header, observed); err != nil {
		return errors.Join(ErrRootEffectivity, err)
	}
	return nil
}
func (h *NativeRootCommittedHistory) VerifyRootReplicaAt(RootNativeSelectedContext, RootSelectedRecord, RootFencePhase, uint32) error {
	// The local shard cannot authenticate a metachain object from its own
	// replica. The independently installed canonical result source must do it.
	return errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending)
}
func (h *NativeRootCommittedHistory) ReadRootRequiredLineagesAt(RootNativeSelectedContext, []byte, uint64, []byte) ([]RootLineage, error) {
	// CEB applicability is selected by its original owner, not by the mere
	// presence of a root pointer. That owner is not bound by this constructor.
	return nil, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending)
}
func (h *NativeRootCommittedHistory) VerifyRootRequiredLineagesAuthenticityAt(RootNativeSelectedContext, []byte, uint64, []byte, []RootLineage) error {
	return errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending)
}
func (h *NativeRootCommittedHistory) ReadRootEffectivityAt(c RootNativeSelectedContext, lineage RootLineage) (nativeRootSelection, error) {
	read, err := h.read(c)
	if err != nil || read.selected.Old.lineage != lineage {
		return nativeRootSelection{}, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	r := read.selected
	selection := nativeRootSelection{version: r.Old, versionKey: bytes.Clone(r.Keys.OldVersion),
		identityKey: bytes.Clone(r.Keys.OldIdentity), currentKey: bytes.Clone(r.Keys.Current), fenceKey: bytes.Clone(r.Keys.Fence)}
	if read.progress != nil {
		old, e1 := (&r04FieldMapping{codec: h.prior.codec}).version(r.Old)
		target, e2 := (&r04FieldMapping{codec: h.prior.codec}).version(r.Target)
		if e1 != nil || e2 != nil {
			return nativeRootSelection{}, keepNodeLocalFault(errors.Join(e1, e2), ErrRootEffectivity)
		}
		selection.progress = read.progress
		selection.transition = &r04TransitionFields{transition: bytes.Clone(r.TransitionID), old: old.ref, target: target.ref}
		selection.localActive = read.progress.Active
		if read.phase >= RootFenceCurrentConvergence {
			selection.version, selection.versionKey, selection.identityKey = r.Target,
				bytes.Clone(r.Keys.TargetVersion), bytes.Clone(r.Keys.TargetIdentity)
		}
	}
	return rootNativeSelectionCopy(selection), nil
}
func (h *NativeRootCommittedHistory) VerifyRootEffectivityAuthenticityAt(c RootNativeSelectedContext, lineage RootLineage, selected nativeRootSelection) error {
	actual, err := h.ReadRootEffectivityAt(c, lineage)
	if err != nil || !reflect.DeepEqual(actual, selected) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return nil
}

var _ RootNativeSelectedHistory = (*NativeRootCommittedHistory)(nil)
