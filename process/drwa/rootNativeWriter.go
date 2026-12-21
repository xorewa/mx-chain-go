package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootNativeKeys are physical coordinates read from the selected root record.
// No value or prefix other than protected storage is selected by this owner.
type RootNativeKeys struct {
	OldVersion, OldIdentity, TargetVersion, TargetIdentity []byte
	Current, Fence, History                                []byte
}

// RootSelectedRecord is supplied by the canonical root-selection owner. Its
// drafts, prior terminal/initial fence, physical keys, phase bindings, credit
// keys, shard
// set and measured bounds must all refer to the same evaluated selected record. This is not an API for a
// transaction to nominate an authority set or a phase allocation.
type RootSelectedRecord struct {
	Old, Target   r04VersionDraft
	TransitionID  []byte
	PriorFence    []byte
	Keys          RootNativeKeys
	PhaseBindings [4][]byte
	CreditKeys    [4][]byte
	Shards        []uint32
	Bounds        r04WorkBounds
}

// RootPhaseReceipt is an independently authenticated, canonically final G3
// completion for the selected transition and one of its four exact phases.
// The complete required shard set is explicit; an uncredited shard, observed
// replica or elapsed time is never a receipt.
type RootPhaseReceipt struct {
	Phase        RootFencePhase
	TransitionID []byte
	Lineage      RootLineage
	Old, Target  RootAuthorityVersion
	Binding      []byte
	Shards       []uint32
	Commitment   []byte
}

// RootNativeSelectedSource owns the authenticated selected record, governed
// start/funding, exact predecessor terminal when rotating again, and canonical
// convergence receipts. The writer cannot derive
// those facts from its own records. No production source is installed here.
type RootNativeSelectedSource interface {
	ReadSelectedRoot() (RootSelectedRecord, error)
	VerifyInitial(RootSelectedRecord) error
	VerifyStart(RootSelectedRecord) error
	ReadCompletedPhase(RootSelectedRecord, RootFencePhase) (RootPhaseReceipt, error)
	VerifyTerminal(RootSelectedRecord) error
	IsInterfaceNil() bool
}

type ArgsRootNativeWriter struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	RecordBytes int
	Boundary    *RollbackContainment
	Source      RootNativeSelectedSource
}

// RootNativeWriter writes the metachain's authoritative root records in its
// original native journal. It grants no ceremony/admission and does not commit
// the store. The outer owner supplies and authenticates every selected input.
type RootNativeWriter struct {
	codec    *registrationRecords
	mapping  *r04FieldMapping
	boundary *RollbackContainment
	source   RootNativeSelectedSource
	gas      *RootGasPhaseOwner
}

func NewRootNativeWriter(args ArgsRootNativeWriter) (*RootNativeWriter, error) {
	if check.IfNil(args.Accounts) || args.Boundary == nil || check.IfNil(args.Source) {
		return nil, ErrRootEffectivity
	}
	member := false
	for _, store := range args.Boundary.stores {
		member = member || store == args.Accounts
	}
	if !member {
		return nil, ErrRootEffectivity
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, ErrRootEffectivity
	}
	mapping, err := newR04FieldMapping(codec)
	if err != nil {
		return nil, err
	}
	return &RootNativeWriter{codec: codec, mapping: mapping, boundary: args.Boundary, source: args.Source}, nil
}

func (w *RootNativeWriter) IsInterfaceNil() bool { return w == nil }

type rootNativeBuilt struct {
	selected                  RootSelectedRecord
	old, target               r04VersionFields
	transition                r04TransitionFields
	initial, active, clear    []byte
	digest                    []byte
	selection, initialHistory []byte
}

func (s RootSelectedRecord) keys() [][]byte {
	k := s.Keys
	return [][]byte{k.OldVersion, k.OldIdentity, k.TargetVersion, k.TargetIdentity, k.Current, k.Fence, k.History}
}

func rootSelectedCopy(in RootSelectedRecord) RootSelectedRecord {
	out := in
	copyDraft := func(d r04VersionDraft) r04VersionDraft {
		d.setID, d.policyRef = bytes.Clone(d.setID), bytes.Clone(d.policyRef)
		members := make([]r04Member, len(d.members))
		for i, member := range d.members {
			members[i] = r04Member{identity: bytes.Clone(member.identity), designation: member.designation}
		}
		d.members = members
		purposes := make([][]byte, len(d.purposes))
		for i, purpose := range d.purposes {
			purposes[i] = bytes.Clone(purpose)
		}
		d.purposes = purposes
		if d.predecessor != nil {
			prior := *d.predecessor
			prior.setID, prior.version.Hash = bytes.Clone(prior.setID), bytes.Clone(prior.version.Hash)
			d.predecessor = &prior
		}
		return d
	}
	out.Old, out.Target = copyDraft(in.Old), copyDraft(in.Target)
	out.TransitionID = bytes.Clone(in.TransitionID)
	out.PriorFence = bytes.Clone(in.PriorFence)
	k := in.Keys
	out.Keys = RootNativeKeys{bytes.Clone(k.OldVersion), bytes.Clone(k.OldIdentity), bytes.Clone(k.TargetVersion),
		bytes.Clone(k.TargetIdentity), bytes.Clone(k.Current), bytes.Clone(k.Fence), bytes.Clone(k.History)}
	for i, binding := range in.PhaseBindings {
		out.PhaseBindings[i] = bytes.Clone(binding)
		out.CreditKeys[i] = bytes.Clone(in.CreditKeys[i])
	}
	out.Shards = append([]uint32(nil), in.Shards...)
	return out
}

func (w *RootNativeWriter) selected() (rootNativeBuilt, error) {
	var b rootNativeBuilt
	if w == nil || w.codec == nil || w.mapping == nil || check.IfNil(w.source) {
		return b, ErrRootEffectivity
	}
	selected, err := w.source.ReadSelectedRoot()
	selected = rootSelectedCopy(selected)
	if err != nil || len(selected.TransitionID) != common.HashSize || len(selected.Shards) == 0 ||
		len(selected.Shards) > maxCarrierLegs || selected.Bounds.recordBytes == 0 {
		return b, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	for i, shard := range selected.Shards {
		if shard != uint32(i) {
			return b, ErrRootEffectivity
		}
	}
	seen := make(map[string]bool)
	for _, key := range selected.keys() {
		if len(key) == 0 || len(key) > w.codec.maxBytes || uint64(len(key)) > selected.Bounds.keyBytes ||
			!bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) || seen[string(key)] {
			return b, ErrRootEffectivity
		}
		seen[string(key)] = true
	}
	for _, binding := range selected.PhaseBindings {
		if len(binding) == 0 || len(binding) > w.codec.maxBytes || seen[string(binding)] {
			return b, ErrRootEffectivity
		}
		seen[string(binding)] = true
	}
	creditCount := 0
	for _, creditKey := range selected.CreditKeys {
		if len(creditKey) == 0 {
			continue
		}
		creditCount++
		if len(creditKey) > w.codec.maxBytes || uint64(len(creditKey)) > selected.Bounds.keyBytes ||
			!bytes.HasPrefix(creditKey, []byte(core.ProtectedKeyPrefix)) || seen[string(creditKey)] {
			return b, ErrRootEffectivity
		}
		seen[string(creditKey)] = true
	}
	if creditCount != 0 && creditCount != len(selected.CreditKeys) {
		return b, ErrRootEffectivity
	}
	old, err := w.mapping.version(selected.Old)
	if err != nil {
		return b, ErrRootEffectivity
	}
	target, err := w.mapping.version(selected.Target)
	if err != nil || !target.ref.successorOf(old.ref) {
		return b, ErrRootEffectivity
	}
	tr := r04TransitionFields{transition: selected.TransitionID, old: old.ref, target: target.ref}
	initial, initialErr := w.mapping.initial(old.ref)
	active, activeErr := w.mapping.fence(tr, true)
	clear, clearErr := w.mapping.fence(tr, false)
	if activeErr != nil || clearErr != nil {
		return b, ErrRootEffectivity
	}
	// A later rotation has a retained predecessor rather than an initial frame.
	if old.ref.version.Version == 1 && initialErr != nil {
		return b, ErrRootEffectivity
	}
	if len(selected.PriorFence) == 0 || len(selected.PriorFence) > w.codec.maxBytes ||
		old.ref.version.Version == 1 && !bytes.Equal(selected.PriorFence, initial) {
		return b, ErrRootEffectivity
	}
	fields := [][]byte{old.body, target.body, selected.TransitionID}
	fields = append(fields, selected.PriorFence)
	fields = append(fields, selected.keys()...)
	fields = append(fields, selected.PhaseBindings[:]...)
	fields = append(fields, selected.CreditKeys[:]...)
	for _, shard := range selected.Shards {
		fields = append(fields, binary.BigEndian.AppendUint32(nil, shard))
	}
	for _, n := range []uint64{selected.Bounds.recordBytes, selected.Bounds.keyBytes, selected.Bounds.records,
		selected.Bounds.retainedBytes, selected.Bounds.proofBytes, selected.Bounds.proofCount} {
		fields = append(fields, binary.BigEndian.AppendUint64(nil, n))
	}
	encoded, err := w.codec.frameBatch(true, fields...)
	if err != nil {
		return b, ErrRootEffectivity
	}
	// All subsequent phases re-read the selected record and compare this digest
	// with the durable history. A changed roster/key/bound cannot be replayed.
	initialHistory, err := w.codec.frameBatch(true, []byte("DRWA/ROOT_SELECTED_INITIAL/v1"), encoded)
	if err != nil {
		return b, ErrRootEffectivity
	}
	b = rootNativeBuilt{selected: selected, old: old, target: target, transition: tr,
		initial: initial, active: active, clear: clear, digest: w.codec.hasher.Compute(string(encoded)),
		selection: encoded, initialHistory: initialHistory}
	return b, nil
}

func (w *RootNativeWriter) account() (state.UserAccountHandler, error) {
	return w.codec.state.systemAccount()
}

// rootNativeValues checks each (key, expected) pair in order and returns the
// first failure of rootNativeValue with its class (Round 57).
func rootNativeValues(account state.UserAccountHandler, pairs ...[2][]byte) error {
	for _, pair := range pairs {
		if err := rootNativeValue(account, pair[0], pair[1]); err != nil {
			return err
		}
	}
	return nil
}

func rootNativeValue(account state.UserAccountHandler, key, expected []byte) error {
	value, _, err := account.RetrieveValue(key)
	// A committed account with no data-trie root has no stored coordinates.
	// Native RetrieveValue reports ErrNilTrie for that proven empty trie; it
	// must still refuse a nonempty expected value or any other read error.
	if errors.Is(err, state.ErrNilTrie) && len(account.GetRootHash()) == 0 && len(expected) == 0 {
		return nil
	}
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	} else if !bytes.Equal(value, expected) {
		return ErrRootEffectivity
	}
	return nil
}

func (w *RootNativeWriter) preflight(b rootNativeBuilt, records []r04RecordWork, proofs ...[]byte) error {
	account, err := w.account()
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	var retained uint64
	retainedKeys := b.selected.keys()
	for _, key := range b.selected.CreditKeys {
		if len(key) != 0 {
			retainedKeys = append(retainedKeys, key)
		}
	}
	for _, key := range retainedKeys {
		value, _, readErr := account.RetrieveValue(key)
		if errors.Is(readErr, state.ErrNilTrie) && len(account.GetRootHash()) == 0 {
			continue
		}
		if readErr != nil {
			return keepNodeLocalFault(readErr, ErrRootEffectivity)
		}
		if len(value) == 0 {
			continue
		}
		size := uint64(len(key) + len(value))
		if retained > b.selected.Bounds.retainedBytes || size > b.selected.Bounds.retainedBytes-retained {
			return ErrRootEffectivity
		}
		retained += size
	}
	_, err = r04Preflight(b.selected.Bounds, retained, records, proofs)
	return err
}

// WriteInitial installs a proved original version and explicit inactive
// fence. This is a separate native first-installation action, never a missing
// record interpreted as a clear fence. Its source must prove lawful genesis.
func (w *RootNativeWriter) WriteInitial() error {
	b, err := w.selected()
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return w.writeInitial(b)
}

func (w *RootNativeWriter) writeInitial(b rootNativeBuilt) error {
	if b.old.ref.version.Version != 1 {
		return ErrRootEffectivity
	}
	if err := w.source.VerifyInitial(b.selected); err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	k := b.selected.Keys
	records := []r04RecordWork{{k.OldVersion, b.old.body}, {k.OldIdentity, b.old.ref.version.Hash},
		{k.Current, b.old.currentValue}, {k.Fence, b.initial}, {k.History, b.initialHistory}}
	if e := w.preflight(b, records); e != nil {
		return keepNodeLocalFault(e, ErrRootEffectivity)
	}
	return w.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		account, e := w.account()
		if e != nil {
			return nil, e
		}
		for i, key := range b.selected.keys() {
			if e = rootNativeValue(account, key, nil); e != nil {
				return nil, fmt.Errorf("root initial coordinate %d: %w", i, e)
			}
		}
		for i, key := range b.selected.CreditKeys {
			if len(key) == 0 {
				continue
			}
			if e = rootNativeValue(account, key, nil); e != nil {
				return nil, fmt.Errorf("root initial credit coordinate %d: %w", i, keepNodeLocalFault(e, ErrRootEffectivity))
			}
		}
		for i, record := range records {
			if e = account.SaveKeyValue(record.key, record.value); e != nil {
				return nil, fmt.Errorf("root initial write %d: %w", i, e)
			}
		}
		if e = w.codec.state.accounts.SaveAccount(account); e != nil {
			return nil, fmt.Errorf("root initial account save: %w", e)
		}
		return nil, nil
	})
}

func (w *RootNativeWriter) initialState(account state.UserAccountHandler, b rootNativeBuilt) error {
	k := b.selected.Keys
	history := b.initialHistory
	if b.old.ref.version.Version != 1 {
		// A later rotation starts at the independently verified terminal
		// predecessor. Its new history coordinate has not been written yet.
		history = nil
	}
	for _, item := range [][2][]byte{{k.OldVersion, b.old.body}, {k.OldIdentity, b.old.ref.version.Hash},
		{k.Current, b.old.currentValue}, {k.Fence, b.selected.PriorFence}, {k.TargetVersion, nil}, {k.TargetIdentity, nil}, {k.History, history}} {
		if err := rootNativeValue(account, item[0], item[1]); err != nil {
			return keepNodeLocalFault(err, ErrRootEffectivity)
		}
	}
	return nil
}

// Start writes the active authoritative fence only after exact selected
// initial-state and governed/funded-start checks. It cannot switch a pointer.
func (w *RootNativeWriter) Start() error {
	if w != nil && w.gas != nil {
		return ErrRootEffectivity
	}
	return w.startWithFunding(nil, nil)
}

// startWithFunding makes the retained value transfer and the active fence one
// native journal write. A bound writer has no unfunded public Start path.
func (w *RootNativeWriter) startWithFunding(expected []byte, hold func(state.UserAccountHandler) error) error {
	b, err := w.selected()
	if err == nil {
		err = w.source.VerifyStart(b.selected)
	}
	if err != nil || (expected != nil && !bytes.Equal(expected, b.digest)) || (w.gas != nil && hold == nil) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	p := RootTransitionProgress{TransitionID: bytes.Clone(b.selected.TransitionID), Lineage: b.old.ref.lineage,
		Old: b.old.ref.version, Target: b.target.ref.version, Current: b.old.ref.version,
		Phase: RootFenceDisseminating, Active: true, Shards: uint32(len(b.selected.Shards))}
	history, err := w.encodeHistory(b, p, [4][]byte{})
	if err != nil {
		return ErrRootEffectivity
	}
	if err = w.preflight(b, []r04RecordWork{{b.selected.Keys.Fence, b.active}, {b.selected.Keys.History, history}}); err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return w.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		account, e := w.account()
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if e = w.initialState(account, b); e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if e = account.SaveKeyValue(b.selected.Keys.Fence, b.active); e != nil {
			return nil, e
		}
		if e = account.SaveKeyValue(b.selected.Keys.History, history); e != nil {
			return nil, e
		}
		if hold != nil {
			if e = hold(account); e != nil {
				return nil, e
			}
		}
		return nil, w.codec.state.accounts.SaveAccount(account)
	})
}

func (w *RootNativeWriter) encodeHistory(b rootNativeBuilt, p RootTransitionProgress, commitments [4][]byte) ([]byte, error) {
	fields := [][]byte{b.digest, b.selected.TransitionID, {byte(p.Phase)}, {0},
		binary.BigEndian.AppendUint64(nil, p.Current.Version), p.Current.Hash}
	if p.Active {
		fields[3] = []byte{1}
	}
	fields = append(fields, commitments[:]...)
	fields = append(fields, b.selection)
	return w.codec.frameBatch(true, fields...)
}

func (w *RootNativeWriter) verifyReceipt(b rootNativeBuilt, phase RootFencePhase, receipt RootPhaseReceipt) error {
	i := int(phase - RootFenceDisseminating)
	if i < 0 || i >= len(b.selected.PhaseBindings) || receipt.Phase != phase ||
		!bytes.Equal(receipt.TransitionID, b.selected.TransitionID) || receipt.Lineage != b.old.ref.lineage ||
		!receipt.Old.equal(b.old.ref.version) || !receipt.Target.equal(b.target.ref.version) ||
		!bytes.Equal(receipt.Binding, b.selected.PhaseBindings[i]) || len(receipt.Commitment) != common.HashSize ||
		len(receipt.Shards) != len(b.selected.Shards) {
		return ErrRootEffectivity
	}
	for j, shard := range b.selected.Shards {
		if receipt.Shards[j] != shard {
			return ErrRootEffectivity
		}
	}
	return nil
}

func (w *RootNativeWriter) readProgress(b rootNativeBuilt, account state.UserAccountHandler) (RootTransitionProgress, [4][]byte, []byte, error) {
	var empty RootTransitionProgress
	var commitments [4][]byte
	// A selected credit allocation cannot be advanced through a source that
	// substitutes its own completion receipt for the native bitmap owner.
	if len(b.selected.CreditKeys[0]) != 0 {
		if _, bound := w.source.(*RootCanonicalAckSource); !bound {
			return empty, commitments, nil, ErrRootEffectivity
		}
	}
	raw, _, err := account.RetrieveValue(b.selected.Keys.History)
	if err != nil {
		return empty, commitments, nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	fields, err := w.codec.unframeBatch(true, raw, 11)
	if err != nil || !bytes.Equal(fields[0], b.digest) || !bytes.Equal(fields[1], b.selected.TransitionID) ||
		len(fields[2]) != 1 || len(fields[3]) != 1 || len(fields[4]) != 8 || len(fields[5]) != common.HashSize ||
		!bytes.Equal(fields[10], b.selection) {
		return empty, commitments, nil, ErrRootEffectivity
	}
	phase := RootFencePhase(fields[2][0])
	if phase < RootFenceDisseminating || phase > RootFenceTerminal || fields[3][0] > 1 {
		return empty, commitments, nil, ErrRootEffectivity
	}
	p := RootTransitionProgress{TransitionID: bytes.Clone(b.selected.TransitionID), Lineage: b.old.ref.lineage,
		Old: b.old.ref.version, Target: b.target.ref.version, Current: RootAuthorityVersion{binary.BigEndian.Uint64(fields[4]), fields[5]},
		Phase: phase, Active: fields[3][0] == 1, Shards: uint32(len(b.selected.Shards))}
	credits := []*[]uint32{&p.FenceACK, &p.TargetReadyACK, &p.CurrentACK, &p.ClearACK}
	for i := range commitments {
		if i < int(phase-RootFenceDisseminating) {
			if len(fields[6+i]) != common.HashSize {
				return empty, commitments, nil, ErrRootEffectivity
			}
			commitments[i] = bytes.Clone(fields[6+i])
			receipt, e := w.source.ReadCompletedPhase(b.selected, RootFencePhase(i)+RootFenceDisseminating)
			if e != nil || w.verifyReceipt(b, RootFencePhase(i)+RootFenceDisseminating, receipt) != nil || !bytes.Equal(receipt.Commitment, commitments[i]) {
				return empty, commitments, nil, keepNodeLocalFault(e, ErrRootEffectivity)
			}
			*credits[i] = append([]uint32(nil), b.selected.Shards...)
		} else if len(fields[6+i]) != 0 {
			return empty, commitments, nil, ErrRootEffectivity
		}
	}
	if p.Validate() != nil {
		return empty, commitments, nil, ErrRootEffectivity
	}
	if e := rootNativeValues(account, [2][]byte{b.selected.Keys.OldVersion, b.old.body},
		[2][]byte{b.selected.Keys.OldIdentity, b.old.ref.version.Hash}); e != nil {
		return empty, commitments, nil, keepNodeLocalFault(e, ErrRootEffectivity)
	}
	k := b.selected.Keys
	if phase >= RootFenceTargetReadiness {
		if e := rootNativeValues(account, [2][]byte{k.TargetVersion, b.target.body},
			[2][]byte{k.TargetIdentity, b.target.ref.version.Hash}); e != nil {
			return empty, commitments, nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
	} else if e := rootNativeValues(account, [2][]byte{k.TargetVersion, nil}, [2][]byte{k.TargetIdentity, nil}); e != nil {
		return empty, commitments, nil, keepNodeLocalFault(e, ErrRootEffectivity)
	}
	current, fence := b.old.currentValue, b.active
	if phase >= RootFenceCurrentConvergence {
		current = b.target.currentValue
	}
	if phase >= RootFenceClearConvergence {
		fence = b.clear
	}
	if e := rootNativeValues(account, [2][]byte{k.Current, current}, [2][]byte{k.Fence, fence}); e != nil {
		return empty, commitments, nil, keepNodeLocalFault(e, ErrRootEffectivity)
	}
	return p, commitments, bytes.Clone(raw), nil
}

// ReadProgress rechecks the native records and every retained canonical phase
// receipt. It does not turn a missing history into an inferred initial root.
func (w *RootNativeWriter) ReadProgress() (RootTransitionProgress, error) {
	b, err := w.selected()
	if err != nil {
		return RootTransitionProgress{}, err
	}
	account, err := w.account()
	if err != nil {
		return RootTransitionProgress{}, err
	}
	p, _, _, err := w.readProgress(b, account)
	return p, err
}

// Advance moves exactly one barrier. The source must provide the complete
// canonical receipt of the current phase; partial, stale and foreign receipts
// cannot make a target, switch the pointer or clear the fence.
func (w *RootNativeWriter) Advance() error {
	if w != nil && w.gas != nil {
		return ErrRootEffectivity
	}
	return w.advanceWithFunding(nil)
}

func (w *RootNativeWriter) advanceWithFunding(hold func(state.UserAccountHandler) error) error {
	b, err := w.selected()
	if err != nil {
		return err
	}
	account, err := w.account()
	if err != nil {
		return err
	}
	p, commitments, raw, err := w.readProgress(b, account)
	if err != nil || p.Phase >= RootFenceTerminal {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	receipt, err := w.source.ReadCompletedPhase(b.selected, p.Phase)
	if err != nil || w.verifyReceipt(b, p.Phase, receipt) != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if p.Phase == RootFenceClearConvergence {
		if err = w.source.VerifyTerminal(b.selected); err != nil {
			return keepNodeLocalFault(err, ErrRootEffectivity)
		}
	}
	commitments[int(p.Phase-RootFenceDisseminating)] = bytes.Clone(receipt.Commitment)
	next := p
	var records []r04RecordWork
	k := b.selected.Keys
	switch p.Phase {
	case RootFenceDisseminating:
		next.Phase = RootFenceTargetReadiness
		next.FenceACK = append([]uint32(nil), b.selected.Shards...)
		records = append(records, r04RecordWork{k.TargetVersion, b.target.body}, r04RecordWork{k.TargetIdentity, b.target.ref.version.Hash})
	case RootFenceTargetReadiness:
		next.Phase, next.Current = RootFenceCurrentConvergence, b.target.ref.version
		next.TargetReadyACK = append([]uint32(nil), b.selected.Shards...)
		records = append(records, r04RecordWork{k.Current, b.target.currentValue})
	case RootFenceCurrentConvergence:
		next.Phase, next.Active = RootFenceClearConvergence, false
		next.CurrentACK = append([]uint32(nil), b.selected.Shards...)
		records = append(records, r04RecordWork{k.Fence, b.clear})
	case RootFenceClearConvergence:
		next.Phase = RootFenceTerminal
		next.ClearACK = append([]uint32(nil), b.selected.Shards...)
	default:
		return ErrRootEffectivity
	}
	if next.Validate() != nil {
		return ErrRootEffectivity
	}
	history, err := w.encodeHistory(b, next, commitments)
	if err != nil {
		return ErrRootEffectivity
	}
	records = append(records, r04RecordWork{k.History, history})
	if err = w.preflight(b, records, receipt.Commitment); err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return w.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		account, e := w.account()
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if e = rootNativeValue(account, k.History, raw); e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		for _, record := range records {
			if e = account.SaveKeyValue(record.key, record.value); e != nil {
				return nil, e
			}
		}
		if hold != nil {
			if e = hold(account); e != nil {
				return nil, e
			}
		}
		return nil, w.codec.state.accounts.SaveAccount(account)
	})
}
