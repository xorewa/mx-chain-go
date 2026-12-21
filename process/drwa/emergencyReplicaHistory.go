package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
)

const emergencyReplicaHistoryPrefix = core.ProtectedKeyPrefix + "DRWA@emergencyReplicaHistory@"

// emergencyReplicaHistory is a storage facet of the existing head owner. It
// holds the exact native final record for every locally applied token version;
// its pending marker cannot be read as a canonical application.
type emergencyReplicaHistory struct {
	owner  *EmergencyHeadOwner
	budget *scopedAdmissionRecords
}

// BindReplicaHistory installs the shard's admitted resource limit once. No
// history writer or hot-path gate exists on nodes without this installation.
func (o *EmergencyHeadOwner) BindReplicaHistory(limits RegistrationResourceLimits) error {
	if o == nil || o.replicaHistory != nil || o.importer == nil || o.args.Coordinator.SelfId() == core.MetachainShardId ||
		limits.Records == 0 || limits.RetainedBytes == 0 || limits.NewRecordsPerEpoch == 0 {
		return ErrEmergencyHead
	}
	o.replicaHistory = &emergencyReplicaHistory{owner: o,
		budget: &scopedAdmissionRecords{codec: o.codec, limits: scopedAdmissionLimits{recordBytes: o.codec.maxBytes,
			records: limits.Records, retainedBytes: limits.RetainedBytes, newRecordsPerEpoch: limits.NewRecordsPerEpoch}}}
	return nil
}

func (h *emergencyReplicaHistory) key(s EmergencyHeadSubject, version uint64) ([]byte, error) {
	if h == nil || h.owner == nil || version == 0 {
		return nil, ErrEmergencyHead
	}
	subject, err := h.owner.key(s)
	if err != nil {
		return nil, err
	}
	framed, err := h.owner.codec.frame(subject, binary.BigEndian.AppendUint64(nil, version))
	if err != nil {
		return nil, err
	}
	return append([]byte(emergencyReplicaHistoryPrefix), framed...), nil
}

func (h *emergencyReplicaHistory) precommit(c emergencyCandidate, predecessor []byte) error {
	if h == nil || h.owner == nil || h.owner.replicaHistory != h {
		return ErrEmergencyHead
	}
	key, err := h.key(c.head.EmergencyHeadSubject, c.head.Version)
	if err != nil {
		return err
	}
	account, err := h.owner.codec.state.systemAccount()
	if err != nil {
		return err
	}
	prior, _, err := account.RetrieveValue(key)
	if err != nil || len(prior) != 0 {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	body, err := h.owner.encodeCandidate(c)
	if err != nil {
		return err
	}
	subject, err := h.owner.key(c.head.EmergencyHeadSubject)
	if err != nil {
		return err
	}
	origin, _, epoch, err := h.owner.importer.ExecutingBlock()
	if err != nil {
		return err
	}
	finalRaw, err := h.owner.heads.encode(pendingFinalCandidate{key: subject, version: c.head.Version,
		predecessor: predecessor, body: body, origin: origin})
	if err != nil {
		return err
	}
	value, err := h.owner.codec.frame(finalRaw, []byte{0})
	if err != nil {
		return err
	}
	write := scopedAdmissionWrite{key, value}
	if err = h.budget.admitsRecords(account, epoch, true, write); err != nil {
		return err
	}
	return h.budget.retain(account, epoch, write)
}

// promote is called only from FinalityImport.Observe in its promotion journal.
// Its exact future record was reserved before StageReplica, so this changes
// one byte and never grows the retained class.
func (h *emergencyReplicaHistory) promote(finalRaw []byte, epoch uint32) error {
	if h == nil || h.owner == nil || h.owner.replicaHistory != h {
		return ErrEmergencyHead
	}
	fields, err := h.owner.codec.unframe(finalRaw, 5)
	if err != nil {
		return err
	}
	c, err := h.owner.decodeFinalCandidate(fields[0], finalRaw)
	if err != nil {
		return err
	}
	key, err := h.key(c.head.EmergencyHeadSubject, c.head.Version)
	if err != nil {
		return err
	}
	account, err := h.owner.codec.state.systemAccount()
	if err != nil {
		return err
	}
	prior, _, err := account.RetrieveValue(key)
	if err != nil || len(prior) == 0 {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	stored, err := h.owner.codec.unframe(prior, 2)
	if err != nil || !bytes.Equal(stored[0], finalRaw) || len(stored[1]) != 1 {
		return ErrEmergencyHead
	}
	if stored[1][0] == 1 {
		return nil
	}
	if stored[1][0] != 0 {
		return ErrEmergencyHead
	}
	value, err := h.owner.codec.frame(finalRaw, []byte{1})
	if err != nil || len(value) != len(prior) {
		return ErrEmergencyHead
	}
	return h.budget.retain(account, epoch, scopedAdmissionWrite{key, value})
}

// ReadReplicaHistory returns only an exact canonically applied version from
// this shard's own native finality writer, including versions since replaced.
func (o *EmergencyHeadOwner) ReadReplicaHistory(s EmergencyHeadSubject, version uint64) (*EmergencyHead, error) {
	if o == nil || o.replicaHistory == nil || !o.isReplica(s) {
		return nil, ErrEmergencyHead
	}
	key, err := o.replicaHistory.key(s, version)
	if err != nil {
		return nil, err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil || len(raw) == 0 {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	fields, err := o.codec.unframe(raw, 2)
	if err != nil || len(fields[1]) != 1 || fields[1][0] != 1 {
		return nil, ErrEmergencyHead
	}
	subject, err := o.key(s)
	if err != nil {
		return nil, err
	}
	c, err := o.decodeFinalCandidate(subject, fields[0])
	if err != nil || c.head.Version != version {
		return nil, ErrEmergencyHead
	}
	return &c.head, nil
}
