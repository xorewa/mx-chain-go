package drwa

import (
	"bytes"
	"errors"
	"reflect"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
)

// ErrRootAuthenticSourcePending is the named P7 acceptance gate. A synthetic
// selection or a protected-looking key cannot discharge original history.
var ErrRootAuthenticSourcePending = errors.New("DRWA authentic selected root source unavailable")

// Only the identical pointer-owned native service may carry selected state
// across the importer, header source and C8 reader. Value-backed interfaces
// are refused without comparing potentially uncomparable dynamic values.
func sameRootNativeOwner(left, right any) bool {
	if left == nil || right == nil {
		return false
	}
	l, r := reflect.ValueOf(left), reflect.ValueOf(right)
	return l.Kind() == reflect.Pointer && r.Kind() == reflect.Pointer &&
		l.Type() == r.Type() && !l.IsNil() && l.Pointer() == r.Pointer()
}

// RootNativeSelectedContext comes only from the original native importer's
// selected execution parent. Every byte passed to a source is detached.
type RootNativeSelectedContext struct {
	Shard                        uint32
	Executing, Predecessor, Root []byte
}

func (c RootNativeSelectedContext) clone() RootNativeSelectedContext {
	return RootNativeSelectedContext{c.Shard, bytes.Clone(c.Executing), bytes.Clone(c.Predecessor), bytes.Clone(c.Root)}
}
func (c RootNativeSelectedContext) equal(other RootNativeSelectedContext) bool {
	return c.Shard == other.Shard && bytes.Equal(c.Executing, other.Executing) &&
		bytes.Equal(c.Predecessor, other.Predecessor) && bytes.Equal(c.Root, other.Root)
}

// RootNativeCreditAllocation is a separately authenticated selection. Its
// transition, phase and shard coordinates must agree with the root record.
// No default physical namespace or synthetic allocation is installed here.
type RootNativeCreditAllocation struct {
	Lineage       RootLineage
	TransitionID  []byte
	PhaseBindings [4][]byte
	Shards        []uint32
	Keys          [4][]byte
}

// RootNativeSelectedHistory is the original history owner's boundary. It
// must prove the selected root and allocation at the context's exact parent,
// the governed action, and authentic provenance. A physical history key must
// be selected before the factory-installed reader can serve any read.
type RootNativeSelectedHistory interface {
	ReadRootSelectedAt(RootNativeSelectedContext) (RootSelectedRecord, error)
	ReadRootCreditAllocationAt(RootNativeSelectedContext, RootSelectedRecord) (RootNativeCreditAllocation, error)
	VerifyRootAuthenticityAt(RootNativeSelectedContext, RootSelectedRecord) error
	VerifyRootInitialAt(RootNativeSelectedContext, RootSelectedRecord) error
	VerifyRootStartAt(RootNativeSelectedContext, RootSelectedRecord) error
	VerifyRootTerminalAt(RootNativeSelectedContext, RootSelectedRecord) error
	VerifyRootReplicaAt(RootNativeSelectedContext, RootSelectedRecord, RootFencePhase, uint32) error
	ReadRootRequiredLineagesAt(RootNativeSelectedContext, []byte, uint64, []byte) ([]RootLineage, error)
	VerifyRootRequiredLineagesAuthenticityAt(RootNativeSelectedContext, []byte, uint64, []byte, []RootLineage) error
	ReadRootEffectivityAt(RootNativeSelectedContext, RootLineage) (nativeRootSelection, error)
	VerifyRootEffectivityAuthenticityAt(RootNativeSelectedContext, RootLineage, nativeRootSelection) error
	IsInterfaceNil() bool
}

// RootNativeAuthenticatedSource binds the metachain writer and shard replica
// to one native selected parent. Completion still comes only from the
// RootCanonicalAckSource's canonical all-shard bitmap.
type RootNativeAuthenticatedSource struct {
	prior   *holderPriorReader
	header  *HeaderTimeContext
	time    headertime.HeaderTimeSource
	history RootNativeSelectedHistory
}

func NewRootNativeAuthenticatedSource(prior *holderPriorReader, header *HeaderTimeContext,
	history RootNativeSelectedHistory) (*RootNativeAuthenticatedSource, error) {
	if prior == nil || prior.codec == nil || prior.codec.state == nil ||
		check.IfNil(prior.codec.state.accounts) || prior.codec.maxBytes <= 0 ||
		check.IfNil(prior.codec.marshaller) || check.IfNil(prior.codec.hasher) ||
		header == nil || check.IfNil(history) {
		return nil, ErrRootEffectivity
	}
	return &RootNativeAuthenticatedSource{prior: prior, header: header, history: history}, nil
}

// NewRootNativeAuthenticatedSourceForFinality binds the C8 source to the
// original importer's selected-parent reader and live evaluated header. The
// history implementation remains a separate, required authentic producer.
func NewRootNativeAuthenticatedSourceForFinality(finality *FinalityImport, time headertime.HeaderTimeSource,
	history RootNativeSelectedHistory) (*RootNativeAuthenticatedSource, error) {
	if finality == nil || check.IfNil(time) || !sameRootNativeOwner(time, time) || check.IfNil(history) {
		return nil, ErrRootEffectivity
	}
	prior := finality.holderPrior
	if finality.args.SelfShardID == core.MetachainShardId {
		prior = finality.metaControlPrior
	}
	if prior == nil || prior.shard != finality.args.SelfShardID || prior.codec == nil || prior.codec.state == nil ||
		check.IfNil(prior.codec.state.accounts) || !sameRootNativeOwner(prior.codec.state.accounts, finality.args.Accounts) ||
		prior.codec.maxBytes <= 0 || check.IfNil(prior.codec.marshaller) || check.IfNil(prior.codec.hasher) {
		return nil, ErrRootEffectivity
	}
	return &RootNativeAuthenticatedSource{prior: prior, time: time, history: history}, nil
}
func (s *RootNativeAuthenticatedSource) IsInterfaceNil() bool { return s == nil }

func (s *RootNativeAuthenticatedSource) context() (RootNativeSelectedContext, error) {
	if s == nil || s.prior == nil || check.IfNil(s.history) {
		return RootNativeSelectedContext{}, ErrRootEffectivity
	}
	header := s.header
	if s.time != nil {
		var err error
		header, err = s.time.EvaluatedHeaderTimeContext()
		if err != nil {
			return RootNativeSelectedContext{}, keepNodeLocalFault(err, ErrRootEffectivity)
		}
	}
	if header == nil {
		return RootNativeSelectedContext{}, ErrRootEffectivity
	}
	c, err := selectedNativeRootContext(s.prior, header)
	if err != nil || len(c.executing) == 0 || len(c.predecessor) == 0 || len(c.root) == 0 {
		return RootNativeSelectedContext{}, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return RootNativeSelectedContext{c.shard, c.executing, c.predecessor, c.root}, nil
}

func (s *RootNativeAuthenticatedSource) recheck(c RootNativeSelectedContext) error {
	after, err := s.context()
	if err != nil || !c.equal(after) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return nil
}

// A source is read-only even when it refuses. The shared native helper
// returns on source error before its post-read comparison, so this boundary
// checks the journal and root on both success and refusal.
func (s *RootNativeAuthenticatedSource) sourceRead(read func() error) error {
	store := s.prior.codec.state.accounts
	before, err := store.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	journal := store.JournalLen()
	readErr := read()
	after, err := store.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	} else if store.JournalLen() != journal || !bytes.Equal(before, after) {
		return ErrRootEffectivity
	}
	return readErr
}

// load reads the independently selected allocation without promoting it to
// authentic-source credit. The public ReadSelectedRoot adds that gate.
func (s *RootNativeAuthenticatedSource) load() (RootNativeSelectedContext, RootSelectedRecord, error) {
	var none RootSelectedRecord
	c, err := s.context()
	if err != nil {
		return RootNativeSelectedContext{}, none, err
	}
	var selected RootSelectedRecord
	var allocation RootNativeCreditAllocation
	err = s.sourceRead(func() error {
		var e error
		selected, e = s.history.ReadRootSelectedAt(c.clone())
		if e != nil {
			return e
		}
		selected = rootSelectedCopy(selected)
		allocation, e = s.history.ReadRootCreditAllocationAt(c.clone(), rootSelectedCopy(selected))
		return e
	})
	if err == nil {
		err = s.recheck(c)
	}
	if err != nil || len(selected.TransitionID) == 0 ||
		!selected.Old.lineage.valid() || selected.Old.lineage != selected.Target.lineage ||
		allocation.Lineage != selected.Old.lineage ||
		!bytes.Equal(allocation.TransitionID, selected.TransitionID) ||
		!slices.Equal(allocation.Shards, selected.Shards) {
		return RootNativeSelectedContext{}, none, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	seen := make(map[string]bool)
	for _, key := range selected.keys() {
		seen[string(key)] = true
	}
	for i, binding := range selected.PhaseBindings {
		if !bytes.Equal(allocation.PhaseBindings[i], binding) || len(selected.CreditKeys[i]) != 0 {
			return RootNativeSelectedContext{}, none, ErrRootEffectivity
		}
		seen[string(binding)] = true
	}
	for i, key := range allocation.Keys {
		if len(key) == 0 || len(key) > s.prior.codec.maxBytes || uint64(len(key)) > selected.Bounds.keyBytes ||
			!bytes.HasPrefix(key, []byte(core.ProtectedKeyPrefix)) || seen[string(key)] {
			return RootNativeSelectedContext{}, none, ErrRootEffectivity
		}
		seen[string(key)] = true
		selected.CreditKeys[i] = bytes.Clone(key)
	}
	return c, selected, nil
}

func (s *RootNativeAuthenticatedSource) authenticated() (RootNativeSelectedContext, RootSelectedRecord, error) {
	c, selected, err := s.load()
	if err != nil {
		return RootNativeSelectedContext{}, RootSelectedRecord{}, err
	}
	err = s.sourceRead(func() error {
		return s.history.VerifyRootAuthenticityAt(c.clone(), rootSelectedCopy(selected))
	})
	if err != nil {
		return RootNativeSelectedContext{}, RootSelectedRecord{}, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending, err)
	}
	if e := s.recheck(c); e != nil {
		return RootNativeSelectedContext{}, RootSelectedRecord{}, keepNodeLocalFault(e, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending))
	}
	return c, selected, nil
}

func (s *RootNativeAuthenticatedSource) ReadSelectedRoot() (RootSelectedRecord, error) {
	_, selected, err := s.authenticated()
	if err != nil {
		return RootSelectedRecord{}, err
	}
	return rootSelectedCopy(selected), nil
}

func (s *RootNativeAuthenticatedSource) verify(selected RootSelectedRecord,
	checkAction func(RootNativeSelectedContext, RootSelectedRecord) error) error {
	c, actual, err := s.authenticated()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, rootSelectedCopy(selected)) {
		return ErrRootEffectivity
	}
	err = s.sourceRead(func() error {
		return checkAction(c.clone(), rootSelectedCopy(actual))
	})
	if err == nil {
		err = s.recheck(c)
	}
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	_, after, err := s.authenticated()
	if err != nil || !reflect.DeepEqual(actual, after) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return nil
}

func (s *RootNativeAuthenticatedSource) VerifyInitial(r RootSelectedRecord) error {
	if s == nil || check.IfNil(s.history) {
		return ErrRootEffectivity
	}
	return s.verify(r, s.history.VerifyRootInitialAt)
}
func (s *RootNativeAuthenticatedSource) VerifyStart(r RootSelectedRecord) error {
	if s == nil || check.IfNil(s.history) {
		return ErrRootEffectivity
	}
	return s.verify(r, s.history.VerifyRootStartAt)
}
func (s *RootNativeAuthenticatedSource) VerifyTerminal(r RootSelectedRecord) error {
	if s == nil || check.IfNil(s.history) {
		return ErrRootEffectivity
	}
	return s.verify(r, s.history.VerifyRootTerminalAt)
}
func (s *RootNativeAuthenticatedSource) VerifyReplica(r RootSelectedRecord, phase RootFencePhase, shard uint32) error {
	if s == nil || check.IfNil(s.history) {
		return ErrRootEffectivity
	}
	c, err := s.context()
	if err != nil || c.Shard != shard || shard >= uint32(len(r.Shards)) || r.Shards[shard] != shard {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return s.verify(r, func(c RootNativeSelectedContext, selected RootSelectedRecord) error {
		if c.Shard != shard || shard >= uint32(len(selected.Shards)) || selected.Shards[shard] != shard {
			return ErrRootEffectivity
		}
		return s.history.VerifyRootReplicaAt(c, selected, phase, shard)
	})
}

// RootNativeAuthenticatedSource cannot synthesize phase completion. Wrap it
// in RootCanonicalAckSource after the authentic source is installed.
func (s *RootNativeAuthenticatedSource) ReadCompletedPhase(RootSelectedRecord, RootFencePhase) (RootPhaseReceipt, error) {
	return RootPhaseReceipt{}, ErrRootEffectivity
}

func (s *RootNativeAuthenticatedSource) readContext(c nativeRootReadContext) (RootNativeSelectedContext, error) {
	actual, err := s.context()
	if err != nil || actual.Shard != c.shard || !bytes.Equal(actual.Executing, c.executing) ||
		!bytes.Equal(actual.Predecessor, c.predecessor) || !bytes.Equal(actual.Root, c.root) {
		return RootNativeSelectedContext{}, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	return actual, nil
}

func (s *RootNativeAuthenticatedSource) selectVerifiedRootLineages(c nativeRootReadContext,
	token []byte, epoch uint64, cebHash []byte) ([]RootLineage, error) {
	if len(token) == 0 || epoch == 0 || len(cebHash) == 0 {
		return nil, ErrRootEffectivity
	}
	selected, err := s.readContext(c)
	if err != nil {
		return nil, err
	}
	var required []RootLineage
	err = s.sourceRead(func() error {
		var e error
		required, e = s.history.ReadRootRequiredLineagesAt(selected.clone(), bytes.Clone(token), epoch, bytes.Clone(cebHash))
		if e != nil || required == nil || len(required) > 3 {
			return ErrRootEffectivity
		}
		seen := make(map[RootLineage]bool)
		for _, lineage := range required {
			if !lineage.valid() || seen[lineage] {
				return ErrRootEffectivity
			}
			seen[lineage] = true
		}
		return s.history.VerifyRootRequiredLineagesAuthenticityAt(selected.clone(), bytes.Clone(token), epoch,
			bytes.Clone(cebHash), append([]RootLineage(nil), required...))
	})
	if err != nil {
		return nil, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending, err)
	}
	if e := s.recheck(selected); e != nil {
		return nil, keepNodeLocalFault(e, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending))
	}
	return append([]RootLineage{}, required...), nil
}

func (s *RootNativeAuthenticatedSource) selectVerifiedRoot(c nativeRootReadContext,
	lineage RootLineage) (nativeRootSelection, error) {
	var none nativeRootSelection
	if !lineage.valid() {
		return none, ErrRootEffectivity
	}
	selected, err := s.readContext(c)
	if err != nil {
		return none, err
	}
	var root nativeRootSelection
	err = s.sourceRead(func() error {
		var e error
		root, e = s.history.ReadRootEffectivityAt(selected.clone(), lineage)
		if e != nil || root.version.lineage != lineage {
			return keepNodeLocalFault(e, ErrRootEffectivity)
		}
		root = rootNativeSelectionCopy(root)
		return s.history.VerifyRootEffectivityAuthenticityAt(selected.clone(), lineage, rootNativeSelectionCopy(root))
	})
	if err != nil {
		return none, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending, err)
	}
	if e := s.recheck(selected); e != nil {
		return none, keepNodeLocalFault(e, errors.Join(ErrRootEffectivity, ErrRootAuthenticSourcePending))
	}
	return rootNativeSelectionCopy(root), nil
}

func rootNativeSelectionCopy(in nativeRootSelection) nativeRootSelection {
	out := in
	out.version = rootSelectedCopy(RootSelectedRecord{Old: in.version}).Old
	out.versionKey, out.identityKey = bytes.Clone(in.versionKey), bytes.Clone(in.identityKey)
	out.currentKey, out.fenceKey = bytes.Clone(in.currentKey), bytes.Clone(in.fenceKey)
	if in.progress != nil {
		progress := *in.progress
		progress.TransitionID = bytes.Clone(progress.TransitionID)
		for _, version := range []*RootAuthorityVersion{&progress.Old, &progress.Target, &progress.Current} {
			version.Hash = bytes.Clone(version.Hash)
		}
		progress.FenceACK = append([]uint32(nil), progress.FenceACK...)
		progress.TargetReadyACK = append([]uint32(nil), progress.TargetReadyACK...)
		progress.CurrentACK = append([]uint32(nil), progress.CurrentACK...)
		progress.ClearACK = append([]uint32(nil), progress.ClearACK...)
		out.progress = &progress
	}
	if in.transition != nil {
		transition := *in.transition
		transition.transition = bytes.Clone(transition.transition)
		transition.old.setID, transition.old.version.Hash = bytes.Clone(transition.old.setID), bytes.Clone(transition.old.version.Hash)
		transition.target.setID, transition.target.version.Hash = bytes.Clone(transition.target.setID), bytes.Clone(transition.target.version.Hash)
		out.transition = &transition
	}
	return out
}

var _ RootNativeSelectedSource = (*RootNativeAuthenticatedSource)(nil)
var _ RootNativeReplicaSource = (*RootNativeAuthenticatedSource)(nil)
var _ nativeRootHistorySource = (*RootNativeAuthenticatedSource)(nil)
