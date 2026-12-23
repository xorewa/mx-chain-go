package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
)

// RegistrationAckReferenceSnapshot is local native retention metadata, not
// proof or admission. The existing LEG digest is the reference identity and
// Outcome is the original admin-history commitment of this acquired origin.
type RegistrationAckReferenceSnapshot struct {
	Consumer, Token, Effect, Outcome []byte
	Leg, Shard                       uint32
}

// RegistrationAckRecordSnapshot identifies exact native record bytes held by
// the source owner. No account proof or caller payload is retained by this type.
type RegistrationAckRecordSnapshot struct {
	Unit         dataRetriever.UnitType
	Shard, Epoch uint32
	Hash, Record []byte
}

// RegistrationAckRetainedSelection can be created only by the verified
// native service. It is not an encoder or accepting request constructor.
type RegistrationAckRetainedSelection struct {
	reference RegistrationAckReferenceSnapshot
	records   []RegistrationAckRecordSnapshot
}

// Snapshot supplies detached local metadata to the native persistence owner.
func (s *RegistrationAckRetainedSelection) Snapshot() (RegistrationAckReferenceSnapshot, []RegistrationAckRecordSnapshot) {
	if s == nil {
		return RegistrationAckReferenceSnapshot{}, nil
	}
	r := s.reference
	r.Consumer, r.Token, r.Effect, r.Outcome = bytes.Clone(r.Consumer), bytes.Clone(r.Token), bytes.Clone(r.Effect), bytes.Clone(r.Outcome)
	records := make([]RegistrationAckRecordSnapshot, len(s.records))
	for i, record := range s.records {
		record.Hash, record.Record = bytes.Clone(record.Hash), bytes.Clone(record.Record)
		records[i] = record
	}
	return r, records
}

// RegistrationAckCompletedReference is minted only by the actual finalized
// meta account observer. A snapshot or acquisition alone cannot release pins.
type RegistrationAckCompletedReference struct {
	consumer, outcome []byte
}

func (c *RegistrationAckCompletedReference) Snapshot() ([]byte, []byte) {
	if c == nil {
		return nil, nil
	}
	return bytes.Clone(c.consumer), bytes.Clone(c.outcome)
}

// RegistrationAckRetentionSource is the original local durable native
// evidence store, with atomic exact registration selection and completion.
type RegistrationAckRetentionSource interface {
	RetainRegistrationAck(*RegistrationAckRetainedSelection) error
	RegistrationAckReferences() ([]RegistrationAckReferenceSnapshot, error)
	ReleaseRegistrationAck(*RegistrationAckCompletedReference) error
}

// RegistrationAckSourceRetention is the same native journal's scoped source
// record read, restricted to an existing exact LEG and outcome. Native proof
// node records are not authority and cannot enter any other consumer.
type RegistrationAckSourceRetention interface {
	RegistrationAckRetentionSource
	RegistrationAckSourceRecords(RegistrationAckReferenceSnapshot) ([]RegistrationAckRecordSnapshot, error)
}

// RegistrationAckDismissedApplication is an opaque local native dismissal
// produced only at the original execution tracker boundary. It is not a
// completed registration or a finality witness.
type RegistrationAckDismissedApplication struct {
	reference RegistrationAckReferenceSnapshot
	hash      []byte
}

func (d *RegistrationAckDismissedApplication) Snapshot() (RegistrationAckReferenceSnapshot, []byte) {
	if d == nil {
		return RegistrationAckReferenceSnapshot{}, nil
	}
	ref := d.reference
	ref.Consumer, ref.Token, ref.Effect, ref.Outcome = bytes.Clone(ref.Consumer), bytes.Clone(ref.Token), bytes.Clone(ref.Effect), bytes.Clone(ref.Outcome)
	return ref, bytes.Clone(d.hash)
}

type registrationAckApplicationRetention interface {
	RegistrationAckSourceRetention
	DismissRegistrationAckApplication(*RegistrationAckDismissedApplication) error
}

// RegistrationAckAnchorSnapshot is local retention metadata for the
// current finalized metachain tuple, independent of individual LEG pins.
type RegistrationAckAnchorSnapshot struct {
	Hash, Root []byte
	Nonce      uint64
}

// RegistrationAckAnchor is produced only by the exact native final owner.
type RegistrationAckAnchor struct {
	ref     RegistrationAckAnchorSnapshot
	records []RegistrationAckRecordSnapshot
}

func (a *RegistrationAckAnchor) Snapshot() (RegistrationAckAnchorSnapshot, []RegistrationAckRecordSnapshot) {
	if a == nil {
		return RegistrationAckAnchorSnapshot{}, nil
	}
	ref := a.ref
	ref.Hash, ref.Root = bytes.Clone(ref.Hash), bytes.Clone(ref.Root)
	records := make([]RegistrationAckRecordSnapshot, len(a.records))
	for i, record := range a.records {
		record.Hash, record.Record = bytes.Clone(record.Hash), bytes.Clone(record.Record)
		records[i] = record
	}
	return ref, records
}

// RegistrationAckAnchorRetentionSource owns the exact current anchor.
type RegistrationAckAnchorRetentionSource interface {
	RetainRegistrationAckAnchor(*RegistrationAckAnchor) error
}

func (s *RegistrationAckWitnessService) retainCurrentRegistrationAnchorLocked() error {
	selection := s.selection
	size := selection.readiness.codec.hasher.Size()
	before, records, err := registrationAckCommittedRecords(selection.owner, selection.final, size)
	if err != nil {
		return err
	}
	after, err := registrationAckSnapshot(selection.final, size)
	if err != nil || !before.Equal(after) {
		return ErrRegistrationAckUnavailable
	}
	err = s.anchorRetention.RetainRegistrationAckAnchor(&RegistrationAckAnchor{
		ref: RegistrationAckAnchorSnapshot{Hash: bytes.Clone(before.GetHash()), Root: bytes.Clone(before.GetRootHash()), Nonce: before.GetNonce()}, records: records,
	})
	if err != nil {
		return err
	}
	after, err = registrationAckSnapshot(selection.final, size)
	if err != nil || !before.Equal(after) {
		return ErrRegistrationAckUnavailable
	}
	return nil
}

// The first settled V3 carrier can still name the last legacy execution.
// With no retained registration there is no V3 ACK certificate to anchor or
// reference to release. Verify that exact native final tuple and wait for a
// V3 final execution; every other absence remains a refusal.
func (s *RegistrationAckWitnessService) waitForV3RegistrationAnchorLocked() (bool, error) {
	selection := s.selection
	size := selection.readiness.codec.hasher.Size()
	before, err := registrationAckSnapshot(selection.final, size)
	if err != nil {
		return false, err
	}
	owner := selection.owner
	header, err := owner.args.Source.Header(owner.SelfShardID(), before.GetHash())
	if err != nil {
		return false, err
	}
	if check.IfNil(header) {
		return false, ErrRegistrationAckUnavailable
	}
	if header.IsHeaderV3() {
		return false, nil
	}
	raw, err := owner.args.Marshaller.Marshal(header)
	if err != nil || header.GetShardID() != owner.SelfShardID() || header.GetNonce() != before.GetNonce() ||
		!bytes.Equal(header.GetRootHash(), before.GetRootHash()) ||
		!bytes.Equal(owner.args.Hasher.Compute(string(raw)), before.GetHash()) {
		return false, ErrRegistrationAckUnavailable
	}
	if err = owner.reader.integrity.Verify(header); err != nil {
		return false, err
	}
	after, err := registrationAckSnapshot(selection.final, size)
	if err != nil || !before.Equal(after) {
		return false, ErrRegistrationAckUnavailable
	}
	return true, nil
}

// retainSelection is called only after the original canonical native verifier
// proved the current source. It pins the exact selected writer bytes before
// handing evidence to the scoped caller; it does not reconstruct unavailable
// historical writer bytes or claim earlier pre-eviction coverage.
func (s *RegistrationAckWitnessService) retainSelection(token []byte, selected selectedRegistrationAck, source nativeRegistrationAppliedSource, w canonicalResultWitness) error {
	return s.retainSelectionWithMode(token, selected, source, w, false)
}

func (s *RegistrationAckWitnessService) retainSelectionWithMode(token []byte, selected selectedRegistrationAck, source nativeRegistrationAppliedSource, w canonicalResultWitness, creation bool) error {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	if s.anchorRetention == nil {
		return ErrRegistrationAckUnavailable
	}
	if creation {
		refs, err := s.retention.RegistrationAckReferences()
		if err != nil {
			return err
		}
		for _, ref := range refs {
			if bytes.Equal(ref.Token, token) && bytes.Equal(ref.Effect, selected.target.EffectID) && ref.Leg == selected.target.Leg && ref.Shard == selected.target.Shard {
				return ErrRegistrationAckUnavailable
			}
		}
	}
	if err := s.retainCurrentRegistrationAnchorLocked(); err != nil {
		return err
	}
	ref, err := s.registrationAckReference(token, selected, source.hash)
	if err != nil {
		return err
	}
	size := s.selection.readiness.codec.hasher.Size()
	records := make([]RegistrationAckRecordSnapshot, 0, 4+2*len(w.MetaHeaders))
	add := func(shard uint32, raw, proof []byte) error {
		h, e := s.host.args.Reader.header(raw, shard)
		if e != nil {
			return e
		}
		unit := dataRetriever.BlockHeaderUnit
		if shard == core.MetachainShardId {
			unit = dataRetriever.MetaBlockUnit
		}
		hash := s.selection.owner.args.Hasher.Compute(string(raw))
		records = append(records, RegistrationAckRecordSnapshot{Unit: unit, Shard: shard, Epoch: h.GetEpoch(), Hash: hash, Record: raw})
		if len(proof) != 0 {
			records = append(records, RegistrationAckRecordSnapshot{Unit: dataRetriever.ProofsUnit, Shard: shard, Epoch: h.GetEpoch(), Hash: hash, Record: proof})
		}
		return nil
	}
	if err = add(core.MetachainShardId, w.Consumer, nil); err != nil {
		return err
	}
	if err = add(selected.target.Shard, w.Account.ExecutedHeader, nil); err != nil {
		return err
	}
	if err = add(selected.target.Shard, w.Account.Header, w.HeaderProof); err != nil {
		return err
	}
	if len(w.MetaHeaders) != len(w.MetaProofs) {
		return ErrRegistrationAckUnavailable
	}
	for i, raw := range w.MetaHeaders {
		if err = add(core.MetachainShardId, raw, w.MetaProofs[i]); err != nil {
			return err
		}
	}
	// A first capture that already satisfies R1 must retain its source
	// account/data paths too; otherwise a later root advance leaves an
	// immutable LEG journal entry that cannot reconstruct its own origin.
	// Independently trim and verify only the visited native item paths.
	reader, err := s.verifyRegistrationSourceItem(selected, source)
	if err != nil {
		return err
	}
	source, err = readRegistrationProofPath(reader, selected, source, source.root, s.host.args.EvidenceBytes)
	if err != nil {
		return err
	}
	executed, err := s.host.args.Reader.header(w.Account.ExecutedHeader, selected.target.Shard)
	if err != nil || !bytes.Equal(s.selection.owner.args.Hasher.Compute(string(w.Account.ExecutedHeader)), source.hash) {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	records = append(records, registrationSourceNodeRecords(s.selection.owner, selected.target.Shard, executed.GetEpoch(), source)...)
	if creation {
		current, e := registrationAckSnapshot(s.selection.final, size)
		if e != nil || current.GetNonce() != selected.target.MetaNonce || !bytes.Equal(current.GetHash(), selected.target.MetaHash) || !bytes.Equal(current.GetRootHash(), selected.target.MetaRoot) {
			return ErrRegistrationAckUnavailable
		}
	}
	return s.retention.RetainRegistrationAck(&RegistrationAckRetainedSelection{reference: ref, records: records})
}

// registrationAckReference binds the exact still-open native registration and
// expected applied item to an observed origin. Its outcome is a retention key
// only until the original consumer's finalized history matches it.
func (s *RegistrationAckWitnessService) registrationAckReference(token []byte, selected selectedRegistrationAck, origin []byte) (RegistrationAckReferenceSnapshot, error) {
	effects := s.selection.readiness.args.Effects
	carrier, err := effects.carrier()
	if err != nil {
		return RegistrationAckReferenceSnapshot{}, err
	}
	envelope, err := carrier.decode(selected.expected)
	if err != nil {
		return RegistrationAckReferenceSnapshot{}, err
	}
	consumer, err := carrier.digest("LEG", selected.target.EffectID, binary.BigEndian.AppendUint32(nil, selected.target.Shard))
	if err != nil || !bytes.Equal(consumer, envelope.legID) || !bytes.Equal(token, envelope.tokenID) {
		return RegistrationAckReferenceSnapshot{}, ErrRegistrationAckUnavailable
	}
	size := effects.codec.hasher.Size()
	history, err := effects.historyEntry(selected.account, token, selected.target.EffectID)
	if err != nil || !bytes.Equal(history[3], envelope.openCommitment) ||
		selected.target.Leg >= uint32(len(history[4])/4) ||
		binary.BigEndian.Uint32(history[4][4*selected.target.Leg:]) != selected.target.Shard ||
		!bytes.Equal(history[5][int(selected.target.Leg)*size:(int(selected.target.Leg)+1)*size], make([]byte, size)) {
		return RegistrationAckReferenceSnapshot{}, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	outcome, err := effects.historyAppliedCommitment(selected.target.EffectID, envelope.openCommitment,
		selected.target.Leg, selected.target.Shard, origin, selected.key, selected.expected)
	if err != nil {
		return RegistrationAckReferenceSnapshot{}, err
	}
	return RegistrationAckReferenceSnapshot{Consumer: consumer, Token: bytes.Clone(token), Effect: bytes.Clone(selected.target.EffectID),
		Outcome: outcome, Leg: selected.target.Leg, Shard: selected.target.Shard}, nil
}

// ReconcileRegistrationAckRetention releases only references whose exact
// original history outcome exists in the current native finalized account.
// It is called by the actual metachain settlement owner, never proposal end.
func (s *RegistrationAckWitnessService) ReconcileRegistrationAckRetention() error {
	if s == nil {
		return nil
	}
	if s.retention == nil || s.selection == nil || s.anchorRetention == nil {
		return ErrRegistrationAckUnavailable
	}
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	refs, err := s.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		waiting, waitErr := s.waitForV3RegistrationAnchorLocked()
		if waitErr != nil || waiting {
			return waitErr
		}
		return s.retainCurrentRegistrationAnchorLocked()
	}
	selection := s.selection
	effects := selection.readiness.args.Effects
	carrier, err := effects.carrier()
	if err != nil {
		return err
	}
	size := selection.readiness.codec.hasher.Size()
	before, err := registrationAckCommittedSnapshot(selection.owner, selection.final, size)
	if err != nil {
		return err
	}
	raw, info, err := selection.repository.GetAccountWithBlockInfo(bytes.Clone(core.SystemAccountAddress), api.AccountQueryOptions{OnFinalBlock: true})
	if err != nil || !before.Equal(info) {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	account, ok := raw.(state.UserAccountHandler)
	if !ok || check.IfNil(account) {
		return ErrRegistrationAckUnavailable
	}
	completed := make(map[string]*RegistrationAckCompletedReference)
	for _, ref := range refs {
		if len(ref.Consumer) != size || len(ref.Outcome) != size || len(ref.Effect) != size || ref.Leg != ref.Shard {
			return ErrRegistrationAckUnavailable
		}
		consumer, e := carrier.digest("LEG", ref.Effect, binary.BigEndian.AppendUint32(nil, ref.Shard))
		if e != nil || !bytes.Equal(consumer, ref.Consumer) {
			return ErrRegistrationAckUnavailable
		}
		readiness, e := selection.readiness.loadAccount(account, ref.Token)
		if e != nil || readiness == nil || ref.Leg >= readiness.shards ||
			!bytes.Equal(ref.Effect, readiness.typeEffect) && !bytes.Equal(ref.Effect, readiness.unsetEffect) {
			return keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
		}
		fields, e := effects.historyEntry(account, ref.Token, ref.Effect)
		if e != nil || ref.Leg >= uint32(len(fields[4])/4) || binary.BigEndian.Uint32(fields[4][4*ref.Leg:]) != ref.Shard {
			return keepNodeLocalFault(e, ErrRegistrationAckUnavailable)
		}
		slot := fields[5][int(ref.Leg)*size : (int(ref.Leg)+1)*size]
		if !bytes.Equal(slot, make([]byte, size)) && bytes.Equal(slot, ref.Outcome) {
			completed[string(ref.Consumer)] = &RegistrationAckCompletedReference{consumer: bytes.Clone(ref.Consumer), outcome: bytes.Clone(ref.Outcome)}
		}
	}
	after, err := registrationAckSnapshot(selection.final, size)
	if err != nil || !before.Equal(after) {
		return ErrRegistrationAckUnavailable
	}
	// Iteration is over the durable sorted input order, not a map order.
	for _, ref := range refs {
		if item := completed[string(ref.Consumer)]; item != nil {
			// Each irreversible durable release belongs to the same verified
			// finalized snapshot. Stop rather than apply remaining releases if
			// finality advanced during a previous durable journal operation.
			current, snapshotErr := registrationAckSnapshot(selection.final, size)
			if snapshotErr != nil || !before.Equal(current) {
				return ErrRegistrationAckUnavailable
			}
			if err = s.retention.ReleaseRegistrationAck(item); err != nil {
				return err
			}
			delete(completed, string(ref.Consumer))
		}
	}
	return s.retainCurrentRegistrationAnchorLocked()
}
