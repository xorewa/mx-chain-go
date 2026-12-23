package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
)

// EmergencySourceProof supplies a bounded witness for a final metachain head
// at the block being executed. Availability is false until the native source
// can supply it. The emergency owner still authenticates the entire witness
// through its installed canonical result reader before the SCR may execute.
type EmergencySourceProof interface {
	FinalEmergencyHeadProof(head EmergencyHead, operation string, previousVersion uint64, previousID []byte) (evidence []byte, available bool, err error)
	IsInterfaceNil() bool
}

// emergencySCRReadiness gates only the selected emergency carrier in the
// existing incoming SCR preprocessor. It is not a queue or a second writer:
// the native miniblock retains the original result and its gas while pending.
type emergencySCRReadiness struct {
	owner                *EmergencyHeadOwner
	proof                EmergencySourceProof
	maxData, maxEvidence int
}

func NewEmergencySCRReadiness(owner *EmergencyHeadOwner, proof EmergencySourceProof, maxData int) (*emergencySCRReadiness, error) {
	return NewEmergencySCRReadinessWithLimits(owner, proof, maxData, maxData)
}

// NewEmergencySCRReadinessWithLimits keeps encoded SCR size separate from
// canonical final-head evidence, which can be much larger than the SCR.
func NewEmergencySCRReadinessWithLimits(owner *EmergencyHeadOwner, proof EmergencySourceProof,
	maxData, maxEvidence int) (*emergencySCRReadiness, error) {
	if owner == nil || owner.importer == nil || owner.args.Coordinator.SelfId() == core.MetachainShardId ||
		check.IfNil(owner.args.ReplicaAuthority) || check.IfNil(proof) || maxData <= 0 || maxEvidence <= 0 {
		return nil, ErrEmergencyHead
	}
	return &emergencySCRReadiness{owner: owner, proof: proof, maxData: maxData, maxEvidence: maxEvidence}, nil
}

func (r *emergencySCRReadiness) IsInterfaceNil() bool { return r == nil }

func (r *emergencySCRReadiness) Ready(scr *smartContractResult.SmartContractResult) (selected, ready bool, err error) {
	if r == nil || scr == nil {
		return false, false, ErrEmergencyHead
	}
	name := []byte(emergencyHeadCarrierFunction)
	if !bytes.Equal(scr.Data, name) && !bytes.HasPrefix(scr.Data, append(bytes.Clone(name), '@')) {
		return false, false, nil
	}
	// Only the metachain ESDT system contract sends the carrier: an
	// asynchronous call of no value to this shard's registry system address.
	// A result of any other shape is user-made, whatever its name; it is not
	// selected and takes its ordinary path (the carrier refuses a caller other
	// than the ESDT system contract as a user error).
	shard := r.owner.args.Coordinator.SelfId()
	if scr.CallType != vmData.AsynchronousCall || scr.Value == nil || scr.Value.Sign() != 0 ||
		!bytes.Equal(scr.SndAddr, core.ESDTSCAddress) || !bytes.Equal(scr.RcvAddr, registryDeltaSystemAddress(shard)) {
		return false, false, nil
	}
	selected = true
	if len(scr.Data) > r.maxData ||
		len(scr.OriginalTxHash) != r.owner.codec.hasher.Size() || scr.GasLimit == 0 || scr.GasPrice == 0 {
		return true, false, ErrEmergencyHead
	}
	parts := bytes.Split(scr.Data, []byte{'@'})
	// The cross-shard processor appends the locked-gas argument after the
	// two async identifiers. vmInputV2 removes that argument before dispatch.
	if len(parts) != 6 || !bytes.Equal(parts[0], name) {
		return true, false, ErrEmergencyHead
	}
	decode := func(part []byte) ([]byte, error) {
		out := make([]byte, hex.DecodedLen(len(part)))
		n, e := hex.Decode(out, part)
		return out[:n], e
	}
	body, e := decode(parts[1])
	if e != nil {
		return true, false, ErrEmergencyHead
	}
	work, e := decode(parts[2])
	if e != nil || len(work) != 8 || binary.BigEndian.Uint64(work) > scr.GasLimit {
		return true, false, ErrEmergencyHead
	}
	delivery, e := decode(parts[3])
	if e != nil {
		return true, false, ErrEmergencyHead
	}
	effect, e := decode(parts[4])
	if e != nil || len(effect) != r.owner.codec.hasher.Size() || len(delivery) != len(effect)+1 ||
		!bytes.Equal(delivery[:len(effect)], effect) || delivery[len(effect)] != byte(shard) ||
		!bytes.Equal(effect, r.owner.codec.hasher.Compute(string(body))) {
		return true, false, ErrEmergencyHead
	}
	locked, e := decode(parts[5])
	if e != nil || len(locked) > 8 || (len(locked) > 0 && locked[0] == 0) ||
		binary.BigEndian.Uint64(append(make([]byte, 8-len(locked)), locked...)) > scr.GasLimit {
		return true, false, ErrEmergencyHead
	}
	fields, e := r.owner.codec.unframe(body, 4)
	if e != nil {
		return true, false, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(e, e))
	}
	if len(fields[2]) != 8 {
		return true, false, ErrEmergencyHead
	}
	head, e := r.owner.decodeHead(fields[0])
	if e != nil {
		return true, false, errors.Join(ErrEmergencyHead, vm.DRWAKeepClass(e, e))
	}
	previousVersion := binary.BigEndian.Uint64(fields[2])
	evidence, available, e := r.proof.FinalEmergencyHeadProof(head, string(fields[1]), previousVersion, fields[3])
	if e != nil {
		return true, false, e
	}
	if !available {
		return true, false, nil
	}
	if len(evidence) == 0 || len(evidence) > r.maxEvidence {
		return true, false, ErrEmergencyHead
	}
	e = verifyRegistrationState(r.owner.heads.boundary.stores, func() error {
		return r.owner.args.ReplicaAuthority.VerifyEmergencyReplica(head, string(fields[1]), previousVersion, fields[3], evidence)
	})
	if e != nil {
		return true, false, e
	}
	// An exact-next successor may arrive before its predecessor's local
	// finality. Keep the native SCR and all its original gas in the pending
	// miniblock. A conflicting or skipped predecessor is still a refusal.
	prior, _, priorErr := r.owner.currentCandidate(head.EmergencyHeadSubject)
	if errors.Is(priorErr, errPendingFinal) {
		return true, false, nil
	}
	if priorErr != nil {
		return true, false, priorErr
	}
	if previousVersion != 0 && (prior == nil || prior.head.Version < previousVersion) {
		return true, false, nil
	}
	if previousVersion != 0 && (prior.head.Version != previousVersion || !bytes.Equal(prior.head.RestrictionID, fields[3])) {
		return true, false, ErrEmergencyHead
	}
	if previousVersion == 0 && prior != nil {
		return true, false, ErrEmergencyHead
	}
	return true, true, nil
}
