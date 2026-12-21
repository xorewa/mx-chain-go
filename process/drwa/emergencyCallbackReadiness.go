package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
)

// emergencyCallbackReadiness holds an early callback and its native gas in
// the existing miniblock until the exact destination final item has a proof.
// It reads state only; the outcome reader repeats verification when executed.
type emergencyCallbackReadiness struct {
	outcome *EmergencyOutcome
	maxData int
}

func NewEmergencyCallbackReadiness(outcome *EmergencyOutcome, maxData int) (*emergencyCallbackReadiness, error) {
	if outcome == nil || outcome.replication == nil || maxData <= 0 {
		return nil, ErrEmergencyHead
	}
	return &emergencyCallbackReadiness{outcome: outcome, maxData: maxData}, nil
}

func (r *emergencyCallbackReadiness) IsInterfaceNil() bool { return r == nil }

func (r *emergencyCallbackReadiness) Ready(scr *smartContractResult.SmartContractResult) (selected, ready bool, err error) {
	if r == nil || scr == nil {
		return false, false, ErrEmergencyHead
	}
	preview := bytes.SplitN(scr.Data, []byte{'@'}, 4)
	if len(preview) < 3 || len(preview[2]) != 2*len(emergencyHeadCarrierFunction) {
		return false, false, nil
	}
	function, e := hex.DecodeString(string(preview[2]))
	if e != nil || !bytes.Equal(function, []byte(emergencyHeadCarrierFunction)) {
		return false, false, nil
	}
	// Only a shard's registry system address answers the carrier: a callback
	// of no value to the ESDT system contract. A result of any other shape is
	// user-made, whatever its data; it is not selected and the contract gives
	// its own answer.
	if scr.CallType != vmData.AsynchronousCallBack || scr.Value == nil || scr.Value.Sign() != 0 ||
		!bytes.Equal(scr.RcvAddr, core.ESDTSCAddress) || len(scr.SndAddr) != len(core.SystemAccountAddress) ||
		!bytes.Equal(scr.SndAddr, registryDeltaSystemAddress(uint32(scr.SndAddr[len(scr.SndAddr)-1]))) {
		return false, false, nil
	}
	selected = true
	if len(scr.Data) > r.maxData {
		return true, false, ErrEmergencyHead
	}
	parts := bytes.Split(scr.Data, []byte{'@'})
	o := r.outcome
	replication := o.replication
	if len(parts) != 10 || len(parts[0]) != 0 ||
		!bytes.Equal(parts[1], []byte("00")) || scr.CallType != vmData.AsynchronousCallBack ||
		scr.Value == nil || scr.Value.Sign() != 0 || !bytes.Equal(scr.RcvAddr, core.ESDTSCAddress) ||
		len(scr.SndAddr) != len(core.SystemAccountAddress) || scr.GasPrice == 0 ||
		len(scr.OriginalTxHash) != replication.owner.codec.hasher.Size() {
		return true, false, ErrEmergencyHead
	}
	shard := uint32(scr.SndAddr[len(scr.SndAddr)-1])
	if shard >= replication.owner.args.Coordinator.NumberOfShards() ||
		!bytes.Equal(scr.SndAddr, registryDeltaSystemAddress(shard)) {
		return true, false, ErrEmergencyHead
	}
	values := make([][]byte, 7)
	for n, part := range parts[3:] {
		values[n], e = hex.DecodeString(string(part))
		if e != nil {
			return true, false, ErrEmergencyHead
		}
	}
	token, versionRaw, effect := values[0], values[1], values[2]
	if len(values[3]) != replication.owner.codec.hasher.Size() ||
		!bytes.Equal(values[4], append(bytes.Clone(effect), byte(shard))) ||
		!bytes.Equal(values[5], effect) || len(values[6]) != 1 || values[6][0] != 0 ||
		len(versionRaw) != 8 || len(effect) != replication.owner.codec.hasher.Size() {
		return true, false, ErrEmergencyHead
	}
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	version := binary.BigEndian.Uint64(versionRaw)
	leg, _, history, e := replication.historicalLeg(s, version)
	if e != nil || !bytes.Equal(leg.effect, effect) {
		return true, false, keepNodeLocalFault(e, ErrEmergencyHead)
	}
	custody, e := replication.funding.ReadEmergencyReserve(effect)
	if e != nil || custody == nil || custody.Version != version || custody.GasPrice != scr.GasPrice ||
		scr.GasLimit > custody.LegGas || !bytes.Equal(custody.OriginalHash, scr.OriginalTxHash) ||
		(len(scr.OriginalSender) != 0 && !bytes.Equal(custody.Payer, scr.OriginalSender)) || shard >= custody.Legs ||
		custody.Settled[shard/8]&(1<<(shard%8)) != 0 {
		return true, false, keepNodeLocalFault(e, ErrEmergencyHead)
	}
	evidence, available, e := o.proof.FinalEmergencyReplicaProof(s, version, shard)
	if e != nil {
		return true, false, e
	}
	if !available {
		return true, false, nil
	}
	if len(evidence) == 0 || len(evidence) > o.work.MaxEvidence {
		return true, false, ErrEmergencyHead
	}
	key, e := replication.owner.key(s)
	if e != nil {
		return true, false, e
	}
	physical, e := replication.owner.heads.key("final", key)
	if e != nil {
		return true, false, e
	}
	e = verifyRegistrationState(replication.owner.heads.boundary.stores, func() error {
		origin, raw, readErr := replication.reader.ReadFinalItem(shard, physical, evidence)
		if readErr != nil || len(origin) != replication.owner.codec.hasher.Size() {
			return keepNodeLocalFault(readErr, ErrEmergencyHead)
		}
		return replication.owner.matchReplica(key, raw, history.candidate.head,
			history.candidate.operation, history.candidate.previousVersion, history.candidate.previousID)
	})
	if e != nil {
		return true, false, e
	}
	return true, true, nil
}
