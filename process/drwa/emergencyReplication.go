package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Experimental carrier class and selector, not registered by default.
// The payer and source/finality gas choreography require an installed,
// independently admitted localnet selection before native registration.
// No retained pricing record is treated as stored gas.
const emergencyHeadCarrierClass = "EmergencyHead"

// EmergencyHeadCarrierClass is the existing funding class of the emergency
// source/replica/acknowledgement composition.
const EmergencyHeadCarrierClass = emergencyHeadCarrierClass
const emergencyHeadCarrierFunction = "DRWAEmergencyHeadExperimental"

// EmergencyHeadCarrierFunction is registered only with an installed source.
const EmergencyHeadCarrierFunction = emergencyHeadCarrierFunction

type emergencyCanonicalReplicaReader interface {
	ReadFinalItem(shard uint32, key, evidence []byte) (origin, value []byte, err error)
}

// emergencyReplication is a native-owner-only composition of the actual
// canonical head and the existing funding owner. Protected native ingress
// verifies the selected payer, proof and prepaid work before each mutation.
type emergencyReplication struct {
	owner   *EmergencyHeadOwner
	funding *CarrierFunding
	reader  emergencyCanonicalReplicaReader
	// Set only by selected native source-route installation. An older
	// experimental direct StageToken cannot then promote without its paid
	// history and custody record.
	prepaidRequired bool
}

func (r *emergencyReplication) leg(s EmergencyHeadSubject) (*setupPhaseLeg, *emergencyCandidate, error) {
	if r == nil || r.owner == nil || r.funding == nil ||
		r.owner.args.Coordinator.SelfId() != core.MetachainShardId || s.Scope != EmergencyTokenScope ||
		r.funding.args.Accounts != r.owner.args.Accounts {
		return nil, nil, ErrEmergencyHead
	}
	c, _, err := r.owner.currentCandidate(s)
	if err != nil {
		if errors.Is(err, errPendingFinal) || errors.Is(err, errInvalidRegistrationRecord) {
			return nil, nil, ErrEmergencyHead
		}
		return nil, nil, err
	}
	if c == nil {
		return nil, nil, ErrEmergencyHead
	}
	leg, err := r.candidateLeg(c)
	return leg, c, err
}

func (r *emergencyReplication) candidateLeg(c *emergencyCandidate) (*setupPhaseLeg, error) {
	raw, err := r.owner.encodeHead(c.head)
	if err != nil {
		return nil, err
	}
	body, err := r.owner.codec.frame(raw, []byte(c.operation), binary.BigEndian.AppendUint64(nil, c.previousVersion), c.previousID)
	if err != nil {
		return nil, err
	}
	effect := r.owner.codec.hasher.Compute(string(body))
	data := []byte(emergencyHeadCarrierFunction + "@" + hexEncode(body))
	return &setupPhaseLeg{effect: effect, data: data}, nil
}

// stageTokenPrepaid binds one token successor, the complete funding partition
// and every emitted destination leg to the same original native journal and
// VM output. The caller must be the protected original ingress; until its
// admitted payer and canonical delivery contract is installed this method is
// unreachable from product routing. The retained funding record is a replay
// guard and price record, not a bank of gas for a later dispatcher.
func (r *emergencyReplication) stageTokenPrepaid(identity EmergencyFundingIdentity, p EmergencyHeadProposal, available uint64, preStageWork ...uint64) (output *vmcommon.VMOutput, err error) {
	if r == nil || r.owner == nil || r.funding == nil || r.owner.history != r ||
		r.owner.args.Coordinator.SelfId() != core.MetachainShardId || p.Scope != EmergencyTokenScope || len(preStageWork) > 1 {
		return nil, ErrEmergencyHead
	}
	boundary := &RollbackContainment{stores: r.owner.heads.boundary.stores, nativeOwned: true}
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		c, predecessor, e := r.owner.proposal(p)
		if e != nil {
			return nil, e
		}
		leg, e := r.candidateLeg(&c)
		if e != nil {
			return nil, e
		}
		history, finalRaw, e := r.precommitHistoryWrite(p.EmergencyHeadSubject, &c, predecessor)
		if e != nil {
			return nil, e
		}
		transition := r.owner.codec.hasher.Compute(string(finalRaw))
		shards := r.owner.args.Coordinator.NumberOfShards()
		_, quote, e := r.funding.emergencyReservePlan(identity, p.Token, transition, leg.effect, c.head.Version, shards, available, history)
		if e != nil {
			return nil, e
		}
		if len(preStageWork) == 1 && preStageWork[0] > quote.Price.Source {
			return nil, ErrCarrierUnderfunded
		}
		if e = r.retainHistory(history); e != nil {
			return nil, e
		}
		reserve, e := r.funding.AcceptEmergencyReserve(identity, p.Token, transition, leg.effect, c.head.Version, shards, available)
		if e != nil {
			return nil, e
		}
		remaining := reserve.Remaining
		e = r.owner.stage(c, predecessor, func(gas uint64) error {
			var subtractErr error
			remaining, subtractErr = core.SafeSubUint64(remaining, gas)
			if subtractErr != nil {
				return ErrCarrierUnderfunded
			}
			return nil
		})
		if e != nil {
			return nil, e
		}
		output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining}
		for shard := uint32(0); shard < shards; shard++ {
			if e = leg.emit(output, shard, reserve.LegGas, reserve.Price.Destination); e != nil {
				return nil, e
			}
		}
		return output, nil
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// dispatch accepts the complete fanout at the active price from the
// executing caller's gas and immediately emits every leg. It is not a
// claim that source admission has carried unspent gas across blocks.
func (r *emergencyReplication) dispatch(s EmergencyHeadSubject, available uint64) (*vmcommon.VMOutput, error) {
	_, candidate, err := r.leg(s)
	if err != nil {
		return nil, err
	}
	return r.dispatchVersion(s, candidate.head.Version, available)
}

// dispatchVersion can emit an exact older retained canonical version. There
// is no ACK barrier between versions or skipped-version/snapshot rule.
func (r *emergencyReplication) dispatchVersion(s EmergencyHeadSubject, version uint64, available uint64) (output *vmcommon.VMOutput, err error) {
	if r == nil || r.prepaidRequired {
		// A selected source has already emitted every leg from its original
		// paid output. A later caller cannot acquire or replace that gas.
		return nil, ErrEmergencyHead
	}
	leg, current, err := r.leg(s)
	if err != nil || version > current.head.Version {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	key, err := r.historyKey(s, version)
	if err != nil {
		return nil, err
	}
	raw, err := r.owner.heads.read(key)
	if err != nil {
		return nil, err
	}
	var writes []scopedAdmissionWrite
	if len(raw) == 0 {
		if current.head.Version != version {
			return nil, ErrEmergencyHead
		}
		write, e := r.historyDispatchWrite(s, current)
		if e != nil {
			return nil, e
		}
		writes = append(writes, write)
	} else {
		leg, _, _, err = r.historicalLeg(s, version)
		if err != nil {
			return nil, err
		}
	}
	shards := r.owner.args.Coordinator.NumberOfShards()
	if err = r.funding.admitsAccept(emergencyHeadCarrierClass, leg.effect, shards, available, writes...); err != nil {
		return nil, err
	}
	boundary := &RollbackContainment{stores: r.owner.heads.boundary.stores, nativeOwned: true}
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		for _, write := range writes {
			if e := r.retainHistory(write); e != nil {
				return nil, e
			}
		}
		reserve, e := r.funding.Accept(emergencyHeadCarrierClass, leg.effect, shards, available)
		if e != nil {
			return nil, e
		}
		if reserve.LegGas == 0 {
			return nil, ErrCarrierFunding
		}
		output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: reserve.Remaining}
		for shard := uint32(0); shard < shards; shard++ {
			if e = leg.emit(output, shard, reserve.LegGas, reserve.Price.Destination); e != nil {
				return nil, e
			}
		}
		return output, nil
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// acknowledge compares the proved canonical local head (not carrier arrival
// or pending state) to this exact effect. The native caller must authenticate
// the evidence/presenter before entering this composition.
func (r *emergencyReplication) acknowledge(s EmergencyHeadSubject, shard uint32, evidence []byte, available uint64) (CarrierOutcomeResult, error) {
	_, current, err := r.leg(s)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	return r.acknowledgeVersion(s, current.head.Version, shard, evidence, available)
}

// acknowledgeVersion authenticates the exact historical local final item,
// not the latest local head or a gas callback. Store its proof commitment
// in the same journal as the funding outcome, including for an earlier
// version whose meta successor already exists.
func (r *emergencyReplication) acknowledgeVersion(s EmergencyHeadSubject, version uint64, shard uint32, evidence []byte, available uint64) (result CarrierOutcomeResult, err error) {
	leg, historyKey, entry, err := r.historicalLeg(s, version)
	if err != nil {
		if errors.Is(err, errInvalidRegistrationRecord) {
			return result, ErrEmergencyHead
		}
		return result, err
	}
	if shard >= r.owner.args.Coordinator.NumberOfShards() || r.reader == nil {
		return result, ErrEmergencyHead
	}
	expected := &entry.candidate
	key, err := r.owner.key(s)
	if err != nil {
		return result, err
	}
	physical, err := r.owner.heads.key("final", key)
	if err != nil {
		return result, err
	}
	boundary := &RollbackContainment{stores: r.owner.heads.boundary.stores, nativeOwned: true}
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		var proof []byte
		e := verifyRegistrationState(r.owner.heads.boundary.stores, func() error {
			origin, raw, e := r.reader.ReadFinalItem(shard, physical, evidence)
			if e != nil || len(origin) != r.owner.codec.hasher.Size() {
				return keepNodeLocalFault(e, ErrEmergencyHead)
			}
			if e = r.owner.matchReplica(key, raw, expected.head, expected.operation, expected.previousVersion, expected.previousID); e != nil {
				return e
			}
			encoded, e := r.funding.codec.frame(leg.effect, binary.BigEndian.AppendUint32(nil, shard), origin, r.owner.codec.hasher.Compute(string(raw)))
			if e != nil {
				return e
			}
			proof = r.owner.codec.hasher.Compute(string(encoded))
			return nil
		})
		if e != nil {
			return nil, e
		}
		width := r.owner.codec.hasher.Size()
		slot := entry.proofs[int(shard)*width : int(shard+1)*width]
		empty := bytes.Equal(slot, make([]byte, width))
		if custody, readErr := r.funding.ReadEmergencyReserve(leg.effect); readErr != nil {
			return nil, readErr
		} else if custody != nil {
			if !entry.prepaid {
				return nil, ErrEmergencyHead
			}
			if custody.Version != version || !bytes.Equal(custody.Token, s.Token) ||
				!bytes.Equal(custody.Transition, r.owner.codec.hasher.Compute(string(entry.raw))) {
				return nil, ErrEmergencyHead
			}
			result, e = r.funding.settleEmergencyReserve(leg.effect, shard, available)
		} else {
			if entry.prepaid {
				return nil, ErrEmergencyHead
			}
			result, e = r.funding.Outcome(emergencyHeadCarrierClass, leg.effect, shard, available)
		}
		if e != nil {
			if errors.Is(e, ErrCarrierFunding) || errors.Is(e, ErrCarrierUnderfunded) || errors.Is(e, errScopedAdmission) {
				return nil, ErrEmergencyHead
			}
			return nil, e
		}
		if result.Applied != empty {
			return nil, ErrEmergencyHead
		}
		if result.Applied {
			copy(slot, proof)
			parts := [][]byte{entry.raw, entry.proofs}
			if entry.prepaid {
				parts = append(parts, []byte{1})
			}
			encoded, e := r.funding.codec.frame(parts...)
			if e != nil {
				return nil, e
			}
			if e = r.retainHistory(scopedAdmissionWrite{historyKey, encoded}); e != nil {
				return nil, e
			}
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	return result, nil
}

var _ emergencyCanonicalReplicaReader = (*ConvergenceHost)(nil)

// matchReplica compares the complete canonical record from the proof, not
// only the restriction ID (which does not commit to every optional field).
func (o *EmergencyHeadOwner) matchReplica(key, raw []byte, h EmergencyHead, op string, previousVersion uint64, previousID []byte) error {
	c, err := o.decodeFinalCandidate(key, raw)
	if err != nil {
		return err
	}
	actual, err := o.encodeHead(c.head)
	if err != nil {
		return err
	}
	expected, err := o.encodeHead(h)
	if err != nil || !bytes.Equal(actual, expected) || c.operation != op || c.previousVersion != previousVersion || !bytes.Equal(c.previousID, previousID) {
		return ErrEmergencyHead
	}
	return nil
}

// emergencyCanonicalSource is the inverse-direction SP2-22 canonical
// result read. Its native block source must be independent of the importer
// mutex; its native carrier ingress must authenticate the actual sender.
type emergencyCanonicalSource struct {
	owner *EmergencyHeadOwner
	host  *ConvergenceHost
}

func (a *emergencyCanonicalSource) IsInterfaceNil() bool { return a == nil }
func (a *emergencyCanonicalSource) VerifyEmergencyReplica(h EmergencyHead, op string, previousVersion uint64, previousID, evidence []byte) error {
	if a == nil || a.owner == nil || a.host == nil || !a.owner.isReplica(h.EmergencyHeadSubject) {
		return ErrEmergencyHead
	}
	key, err := a.owner.key(h.EmergencyHeadSubject)
	if err != nil {
		return err
	}
	physical, err := a.owner.heads.key("final", key)
	if err != nil {
		return err
	}
	w, err := a.host.witness(evidence)
	if err != nil {
		return err
	}
	committed, consumer, _, err := a.host.args.Block.ExecutingBlock()
	if err != nil {
		return err
	}
	w.Consumer = consumer
	origin := a.owner.codec.hasher.Compute(string(w.Account.ExecutedHeader))
	raw, err := a.host.args.Reader.read(committed, a.owner.args.Coordinator.SelfId(), core.MetachainShardId, origin, physical, w, a.host.args.EvidenceBytes)
	if err != nil {
		return err
	}
	return a.owner.matchReplica(key, raw, h, op, previousVersion, previousID)
}

var _ EmergencyReplicaAuthority = (*emergencyCanonicalSource)(nil)

// redrive retransmits the same current-version leg at its retained price.
// Historical serviceability and redrive authorization are owner decisions;
// this has no native ingress and cannot select or dispose of older effects.
func (r *emergencyReplication) redrive(s EmergencyHeadSubject, shard uint32, available uint64) (output *vmcommon.VMOutput, err error) {
	_, current, err := r.leg(s)
	if err != nil {
		return nil, err
	}
	return r.redriveVersion(s, current.head.Version, shard, available)
}

func (r *emergencyReplication) redriveVersion(s EmergencyHeadSubject, version uint64, shard uint32, available uint64) (output *vmcommon.VMOutput, err error) {
	leg, _, _, err := r.historicalLeg(s, version)
	if err != nil || shard >= r.owner.args.Coordinator.NumberOfShards() {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	boundary := &RollbackContainment{stores: r.owner.heads.boundary.stores, nativeOwned: true}
	err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
		reserve, e := r.funding.Redrive(emergencyHeadCarrierClass, leg.effect, shard, available)
		if e != nil {
			return nil, e
		}
		output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: reserve.Remaining}
		if e = leg.emit(output, shard, reserve.LegGas, reserve.Price.Destination); e != nil {
			return nil, e
		}
		return output, nil
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// stageCarrier is the experimental destination half of dispatch/redrive.
// The protected native ingress must establish actual sender, identity, input
// limits, evidence and measured pre-stage work. None is inferred from SCR
// arguments. Finalization is charged from the same destination work limit;
// the outcome/completion portion cannot be used by the destination.
func (o *EmergencyHeadOwner) stageCarrier(body, work, evidence []byte, provided, used uint64) (uint64, error) {
	if o == nil || len(work) != 8 {
		return 0, ErrEmergencyHead
	}
	workLimit := binary.BigEndian.Uint64(work)
	if _, err := CarrierDestinationGas(provided, workLimit, used); err != nil {
		return 0, err
	}
	fields, err := o.codec.unframe(body, 4)
	if err != nil || len(fields[2]) != 8 {
		return 0, ErrEmergencyHead
	}
	head, err := o.decodeHead(fields[0])
	if err != nil {
		return 0, err
	}
	remaining := provided - used
	err = o.StageReplica(head, string(fields[1]), binary.BigEndian.Uint64(fields[2]), fields[3], evidence, func(gas uint64) error {
		total, e := core.SafeAddUint64(used, gas)
		if e != nil {
			return ErrCarrierUnderfunded
		}
		remaining, e = CarrierDestinationGas(provided, workLimit, total)
		return e
	})
	if err != nil {
		return 0, err
	}
	return remaining, nil
}
