package drwa

import (
	"bytes"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootFinalItemReader is the installed DRWAStateAck canonical item reader.
// The production ConvergenceHost implements it; C1 supplies its canonical
// header/result/root proof inputs for the block in execution.
type RootFinalItemReader interface {
	ReadFinalItem(shard uint32, key, evidence []byte) (origin, value []byte, err error)
	IsInterfaceNil() bool
}

// RootCanonicalAckSource leaves selection and governance with their owning
// source, while obtaining completed phases only from retained native credits.
type RootCanonicalAckSource struct {
	selected RootNativeSelectedSource
	credits  *RootNativeAckCredit
}

func NewRootCanonicalAckSource(selected RootNativeSelectedSource) (*RootCanonicalAckSource, error) {
	if check.IfNil(selected) {
		return nil, ErrRootEffectivity
	}
	return &RootCanonicalAckSource{selected: selected}, nil
}
func (s *RootCanonicalAckSource) IsInterfaceNil() bool { return s == nil }
func (s *RootCanonicalAckSource) ReadSelectedRoot() (RootSelectedRecord, error) {
	if s == nil {
		return RootSelectedRecord{}, ErrRootEffectivity
	}
	return s.selected.ReadSelectedRoot()
}
func (s *RootCanonicalAckSource) VerifyInitial(r RootSelectedRecord) error {
	if s == nil {
		return ErrRootEffectivity
	}
	return s.selected.VerifyInitial(r)
}
func (s *RootCanonicalAckSource) VerifyStart(r RootSelectedRecord) error {
	if s == nil {
		return ErrRootEffectivity
	}
	return s.selected.VerifyStart(r)
}
func (s *RootCanonicalAckSource) VerifyTerminal(r RootSelectedRecord) error {
	if s == nil {
		return ErrRootEffectivity
	}
	return s.selected.VerifyTerminal(r)
}
func (s *RootCanonicalAckSource) ReadCompletedPhase(r RootSelectedRecord, phase RootFencePhase) (RootPhaseReceipt, error) {
	if s == nil || s.credits == nil {
		return RootPhaseReceipt{}, ErrRootEffectivity
	}
	return s.credits.ReadCompletedPhase(r, phase)
}

// RootNativeAckCredit retains a fixed bitmap and one canonical execution
// identity per required shard and phase in the metachain native journal. It
// cannot infer credit from an observed replica or from elapsed time.
type RootNativeAckCredit struct {
	writer *RootNativeWriter
	reader RootFinalItemReader
}

func NewRootNativeAckCredit(writer *RootNativeWriter, reader *ConvergenceHost) (*RootNativeAckCredit, error) {
	if writer == nil || writer.codec == nil || writer.boundary == nil || check.IfNil(reader) {
		return nil, ErrRootEffectivity
	}
	source, ok := writer.source.(*RootCanonicalAckSource)
	if !ok || source.credits != nil {
		return nil, ErrRootEffectivity
	}
	b, err := writer.selected()
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	for _, key := range b.selected.CreditKeys {
		if len(key) == 0 {
			return nil, ErrRootEffectivity
		}
	}
	c := &RootNativeAckCredit{writer: writer, reader: reader}
	source.credits = c
	return c, nil
}
func (c *RootNativeAckCredit) IsInterfaceNil() bool { return c == nil }

func (c *RootNativeAckCredit) read(b rootNativeBuilt, phase RootFencePhase) ([]byte, [][]byte, []byte, error) {
	var empty [][]byte
	if phase < RootFenceDisseminating || phase > RootFenceClearConvergence {
		return nil, nil, nil, ErrRootEffectivity
	}
	binding := b.selected.PhaseBindings[phase-RootFenceDisseminating]
	key := b.selected.CreditKeys[phase-RootFenceDisseminating]
	account, err := c.writer.account()
	if err != nil {
		return nil, nil, nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	raw, _, err := account.RetrieveValue(key)
	if errors.Is(err, state.ErrNilTrie) && len(account.GetRootHash()) == 0 {
		raw, err = nil, nil
	}
	if err != nil {
		return nil, nil, nil, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	origins := make([][]byte, len(b.selected.Shards))
	if len(raw) == 0 {
		return key, origins, nil, nil
	}
	fields, err := c.writer.codec.unframeBatch(true, raw, 3+len(origins))
	if err != nil || !bytes.Equal(fields[0], b.digest) || !bytes.Equal(fields[1], binding) ||
		len(fields[2]) != (len(origins)+7)/8 {
		return nil, empty, nil, ErrRootEffectivity
	}
	seenOrigins := make(map[string]bool, len(origins))
	for i := range origins {
		present := fields[2][i/8]&(1<<uint(i%8)) != 0
		if present != (len(fields[3+i]) == common.HashSize) {
			return nil, empty, nil, ErrRootEffectivity
		}
		if !present && len(fields[3+i]) != 0 {
			return nil, empty, nil, ErrRootEffectivity
		}
		if present && seenOrigins[string(fields[3+i])] {
			return nil, empty, nil, ErrRootEffectivity
		}
		if present {
			seenOrigins[string(fields[3+i])] = true
		}
		origins[i] = bytes.Clone(fields[3+i])
	}
	for i := len(origins); i < len(fields[2])*8; i++ {
		if fields[2][i/8]&(1<<uint(i%8)) != 0 {
			return nil, empty, nil, ErrRootEffectivity
		}
	}
	return key, origins, bytes.Clone(raw), nil
}

func (c *RootNativeAckCredit) encode(b rootNativeBuilt, phase RootFencePhase, origins [][]byte) ([]byte, error) {
	bitmap := make([]byte, (len(origins)+7)/8)
	for i, origin := range origins {
		if len(origin) == common.HashSize {
			bitmap[i/8] |= 1 << uint(i%8)
		}
	}
	fields := [][]byte{b.digest, b.selected.PhaseBindings[phase-RootFenceDisseminating], bitmap}
	fields = append(fields, origins...)
	return c.writer.codec.frameBatch(true, fields...)
}

// Credit requires the exact DRWAStateAck, history marker and all phase-local
// root coordinates at one canonically final executed shard header. The
// stateEvidence order is old version, old identity, current, fence, then
// target version and identity once target readiness has begun.
func (c *RootNativeAckCredit) Credit(phase RootFencePhase, shard uint32, ackEvidence, markerEvidence []byte, stateEvidence ...[]byte) error {
	return c.credit(phase, shard, ackEvidence, markerEvidence, true, stateEvidence...)
}

// credit can participate in one enclosing native journal for a complete
// all-shard paid presentation. The public single-shard operation retains its
// own rollback boundary; only the paid all-shard carrier passes single=false.
func (c *RootNativeAckCredit) credit(phase RootFencePhase, shard uint32, ackEvidence, markerEvidence []byte, single bool, stateEvidence ...[]byte) error {
	if c == nil || c.writer == nil || check.IfNil(c.reader) {
		return ErrRootEffectivity
	}
	b, err := c.writer.selected()
	if err != nil || phase < RootFenceDisseminating || phase > RootFenceClearConvergence ||
		shard >= uint32(len(b.selected.Shards)) || b.selected.Shards[shard] != shard {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	account, err := c.writer.account()
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	history, _, err := account.RetrieveValue(b.selected.Keys.History)
	if err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	fields, err := c.writer.codec.unframeBatch(true, history, 11)
	if err != nil || !bytes.Equal(fields[0], b.digest) || !bytes.Equal(fields[1], b.selected.TransitionID) ||
		!bytes.Equal(fields[10], b.selection) ||
		len(fields[2]) != 1 || RootFencePhase(fields[2][0]) != phase {
		return ErrRootEffectivity
	}
	key, origins, raw, err := c.read(b, phase)
	if err != nil {
		return err
	}
	if len(stateEvidence) > maxCarrierLegs || uint64(len(stateEvidence))+2 > b.selected.Bounds.proofCount {
		return ErrRootEffectivity
	}
	proofs := append([][]byte{ackEvidence, markerEvidence}, stateEvidence...)
	var proofBytes uint64
	for _, proof := range proofs {
		size := uint64(len(proof))
		if size == 0 || proofBytes > b.selected.Bounds.proofBytes || size > b.selected.Bounds.proofBytes-proofBytes {
			return ErrRootEffectivity
		}
		proofBytes += size
	}
	ackKey, expected, err := convergenceAckItem(c.writer.codec, b.selected.PhaseBindings[phase-RootFenceDisseminating], shard)
	if err != nil {
		return ErrRootEffectivity
	}
	origin, value, err := c.reader.ReadFinalItem(shard, ackKey, ackEvidence)
	if err != nil || len(origin) != common.HashSize || !bytes.Equal(value, expected) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	marker, err := c.writer.codec.frameBatch(true, b.digest, b.selected.TransitionID, []byte{byte(phase)})
	if err != nil {
		return ErrRootEffectivity
	}
	markerOrigin, markerValue, err := c.reader.ReadFinalItem(shard, b.selected.Keys.History, markerEvidence)
	if err != nil || !bytes.Equal(markerOrigin, origin) || !bytes.Equal(markerValue, marker) {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	current, fence := b.old.currentValue, b.active
	if phase >= RootFenceCurrentConvergence {
		current = b.target.currentValue
	}
	if phase >= RootFenceClearConvergence {
		fence = b.clear
	}
	items := []r04RecordWork{{b.selected.Keys.OldVersion, b.old.body}, {b.selected.Keys.OldIdentity, b.old.ref.version.Hash},
		{b.selected.Keys.Current, current}, {b.selected.Keys.Fence, fence}}
	if phase >= RootFenceTargetReadiness {
		items = append(items, r04RecordWork{b.selected.Keys.TargetVersion, b.target.body},
			r04RecordWork{b.selected.Keys.TargetIdentity, b.target.ref.version.Hash})
	}
	if len(stateEvidence) != len(items) {
		return ErrRootEffectivity
	}
	for i, item := range items {
		itemOrigin, itemValue, e := c.reader.ReadFinalItem(shard, item.key, stateEvidence[i])
		if e != nil || !bytes.Equal(itemOrigin, origin) || !bytes.Equal(itemValue, item.value) {
			return keepNodeLocalFault(e, ErrRootEffectivity)
		}
	}
	if len(origins[shard]) != 0 {
		if bytes.Equal(origins[shard], origin) {
			return nil
		}
		return ErrRootEffectivity
	}
	for _, creditedOrigin := range origins {
		if bytes.Equal(creditedOrigin, origin) {
			return ErrRootEffectivity
		}
	}
	origins[shard] = bytes.Clone(origin)
	value, err = c.encode(b, phase, origins)
	if err != nil {
		return ErrRootEffectivity
	}
	// The update replaces one bounded record. Proofs are charged in the same
	// measured workset; the old value remains part of retained obligations.
	if err = c.writer.preflight(b, []r04RecordWork{{key, value}}, proofs...); err != nil {
		return keepNodeLocalFault(err, ErrRootEffectivity)
	}
	write := func() (*vmcommon.VMOutput, error) {
		account, e := c.writer.account()
		if e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if e = rootNativeValues(account, [2][]byte{key, raw}, [2][]byte{b.selected.Keys.History, history}); e != nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		if e = account.SaveKeyValue(key, value); e != nil {
			return nil, e
		}
		return nil, c.writer.codec.state.accounts.SaveAccount(account)
	}
	if single {
		return c.writer.boundary.Execute(write)
	}
	_, err = write()
	return err
}

func (c *RootNativeAckCredit) ReadCompletedPhase(selected RootSelectedRecord, phase RootFencePhase) (RootPhaseReceipt, error) {
	if c == nil || c.writer == nil {
		return RootPhaseReceipt{}, ErrRootEffectivity
	}
	b, err := c.writer.selected()
	if err != nil || !reflect.DeepEqual(b.selected, rootSelectedCopy(selected)) || phase < RootFenceDisseminating || phase > RootFenceClearConvergence {
		return RootPhaseReceipt{}, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	_, origins, _, err := c.read(b, phase)
	if err != nil {
		return RootPhaseReceipt{}, err
	}
	for _, origin := range origins {
		if len(origin) != common.HashSize {
			return RootPhaseReceipt{}, ErrRootEffectivity
		}
	}
	encoded, err := c.encode(b, phase, origins)
	if err != nil {
		return RootPhaseReceipt{}, err
	}
	return RootPhaseReceipt{Phase: phase, TransitionID: bytes.Clone(b.selected.TransitionID), Lineage: b.old.ref.lineage,
		Old: b.old.ref.version, Target: b.target.ref.version,
		Binding: bytes.Clone(b.selected.PhaseBindings[phase-RootFenceDisseminating]),
		Shards:  append([]uint32(nil), b.selected.Shards...), Commitment: c.writer.codec.hasher.Compute(string(encoded))}, nil
}

var _ RootNativeSelectedSource = (*RootCanonicalAckSource)(nil)
