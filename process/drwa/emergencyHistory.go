package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
)

const emergencyHistoryPrefix = core.ProtectedKeyPrefix + "DRWA@emergencyHistory@"

// An entry is the exact canonical-final origin record and fixed-width slots
// for independently authenticated final destination applications. The slots
// are reserved at dispatch; acknowledgement cannot grow retained storage.
// This is an experimental history over the existing dispatched carrier, not
// approval of its post-finality payer or the native G3 crossing contract.
type emergencyHistoryEntry struct {
	raw, proofs []byte
	candidate   emergencyCandidate
	prepaid     bool
}

func (r *emergencyReplication) IsInterfaceNil() bool { return r == nil }

// bindHistory connects the exact origin writer to the bounded history owner.
// It does not register a native ingress or establish a gas price. Before a
// successor can overwrite a canonical head, its original identity is retained.
func (r *emergencyReplication) bindHistory() error {
	if r == nil || r.owner == nil || r.funding == nil || r.owner.history != nil ||
		r.owner.args.Coordinator.SelfId() != core.MetachainShardId || r.funding.args.Accounts != r.owner.args.Accounts {
		return ErrEmergencyHead
	}
	r.owner.history = r
	return nil
}

func (r *emergencyReplication) retainPrevious(s EmergencyHeadSubject) error {
	current, _, err := r.owner.currentCandidate(s)
	if err != nil || current == nil {
		return err
	}
	key, err := r.historyKey(s, current.head.Version)
	if err != nil {
		return err
	}
	raw, err := r.owner.heads.read(key)
	if err != nil {
		return err
	}
	if len(raw) != 0 {
		_, retained, e := r.history(s, current.head.Version)
		if e != nil {
			return e
		}
		subjectKey, e := r.owner.key(s)
		if e != nil {
			return e
		}
		final, _, e := r.owner.heads.final(subjectKey)
		if e != nil || !bytes.Equal(final, retained.raw) {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		return nil
	}
	write, err := r.historyDispatchWrite(s, current)
	if err != nil {
		return err
	}
	return r.retainHistory(write)
}

func (r *emergencyReplication) historyKey(s EmergencyHeadSubject, version uint64) ([]byte, error) {
	key, err := r.owner.key(s)
	if err != nil {
		return nil, err
	}
	id, err := r.owner.codec.frame(key, binary.BigEndian.AppendUint64(nil, version))
	if err != nil {
		return nil, err
	}
	return append([]byte(emergencyHistoryPrefix), id...), nil
}

func (r *emergencyReplication) history(s EmergencyHeadSubject, version uint64) ([]byte, *emergencyHistoryEntry, error) {
	key, err := r.historyKey(s, version)
	if err != nil {
		return nil, nil, err
	}
	raw, err := r.owner.heads.read(key)
	if err != nil {
		if errors.Is(err, errPendingFinal) {
			return nil, nil, ErrEmergencyHead
		}
		return nil, nil, err
	}
	if len(raw) == 0 {
		return nil, nil, ErrEmergencyHead
	}
	fields, err := r.funding.codec.unframe(raw, 3)
	prepaid := err == nil
	if err == nil {
		if len(fields[2]) != 1 || fields[2][0] != 1 {
			return nil, nil, ErrEmergencyHead
		}
	} else {
		fields, err = r.funding.codec.unframe(raw, 2)
	}
	if err != nil || len(fields[1]) != int(r.owner.args.Coordinator.NumberOfShards())*r.owner.codec.hasher.Size() {
		return nil, nil, ErrEmergencyHead
	}
	subjectKey, err := r.owner.key(s)
	if err != nil {
		return nil, nil, err
	}
	candidate, err := r.owner.decodeFinalCandidate(subjectKey, fields[0])
	if err != nil || candidate.head.Version != version {
		return nil, nil, ErrEmergencyHead
	}
	return key, &emergencyHistoryEntry{raw: fields[0], proofs: fields[1], candidate: candidate, prepaid: prepaid}, nil
}

// historyDispatchWrite is derived only from the current canonical-final
// record. No caller-provided head or proof can populate history. Every
// version must be dispatched exactly once; earlier incomplete outcomes do
// not block dispatch of the next canonical version.
func (r *emergencyReplication) historyDispatchWrite(s EmergencyHeadSubject, c *emergencyCandidate) (scopedAdmissionWrite, error) {
	var none scopedAdmissionWrite
	key, err := r.historyKey(s, c.head.Version)
	if err != nil {
		return none, err
	}
	existing, err := r.owner.heads.read(key)
	if err != nil || len(existing) != 0 {
		return none, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	if c.previousVersion != 0 {
		_, prior, e := r.history(s, c.previousVersion)
		if e != nil || r.owner.checkSuccessor(*c, &prior.candidate.head) != nil {
			return none, keepNodeLocalFault(e, ErrEmergencyHead)
		}
	} else if err = r.owner.checkSuccessor(*c, nil); err != nil {
		return none, err
	}
	subjectKey, err := r.owner.key(s)
	if err != nil {
		return none, err
	}
	final, _, err := r.owner.heads.final(subjectKey)
	if err != nil || len(final) == 0 {
		return none, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	proofs := make([]byte, int(r.owner.args.Coordinator.NumberOfShards())*r.owner.codec.hasher.Size())
	value, err := r.funding.codec.frame(final, proofs)
	if err != nil {
		return none, err
	}
	return scopedAdmissionWrite{key: key, value: value}, nil
}

// precommitHistoryWrite reserves the exact candidate and its fixed replica
// slots in the writing transaction. It is not an assertion of finality: the
// inventory reader still requires the matching canonical-final head and all
// terminal shard proofs before reporting this version complete.
func (r *emergencyReplication) precommitHistoryWrite(s EmergencyHeadSubject, c *emergencyCandidate, predecessor []byte) (scopedAdmissionWrite, []byte, error) {
	var none scopedAdmissionWrite
	if r == nil || c == nil || r.owner == nil || r.funding == nil || r.owner.importer == nil {
		return none, nil, ErrEmergencyHead
	}
	key, err := r.historyKey(s, c.head.Version)
	if err != nil {
		return none, nil, err
	}
	prior, err := r.owner.heads.read(key)
	if err != nil || len(prior) != 0 {
		return none, nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	body, err := r.owner.encodeCandidate(*c)
	if err != nil {
		return none, nil, err
	}
	subjectKey, err := r.owner.key(s)
	if err != nil {
		return none, nil, err
	}
	origin, _, _, err := r.owner.importer.ExecutingBlock()
	if err != nil {
		return none, nil, err
	}
	raw, err := r.owner.heads.encode(pendingFinalCandidate{key: subjectKey, version: c.head.Version,
		predecessor: predecessor, body: body, origin: origin})
	if err != nil {
		return none, nil, err
	}
	proofs := make([]byte, int(r.owner.args.Coordinator.NumberOfShards())*r.owner.codec.hasher.Size())
	value, err := r.funding.codec.frame(raw, proofs, []byte{0})
	if err != nil {
		return none, nil, err
	}
	return scopedAdmissionWrite{key: key, value: value}, raw, nil
}

// promotePrepaidHistory flips the fixed one-byte readiness marker only when
// the exact source final item is promoted. The caller is FinalityImport's
// Observe within its own journal and lock, so epoch is supplied by that
// import; reentering its ExecutingBlock method here would deadlock.
func (r *emergencyReplication) promotePrepaidHistory(finalRaw []byte, epoch uint32) error {
	if r == nil || r.owner == nil || r.funding == nil || r.owner.history != r {
		return ErrEmergencyHead
	}
	fields, err := r.owner.codec.unframe(finalRaw, 5)
	if err != nil {
		return err
	}
	c, err := r.owner.decodeFinalCandidate(fields[0], finalRaw)
	if err != nil {
		return err
	}
	key, err := r.historyKey(c.head.EmergencyHeadSubject, c.head.Version)
	if err != nil {
		return err
	}
	prior, err := r.owner.heads.read(key)
	if err != nil {
		return err
	}
	if len(prior) == 0 {
		if r.prepaidRequired {
			return ErrEmergencyHead
		}
		return nil
	}
	stored, err := r.funding.codec.unframe(prior, 3)
	if err != nil || len(stored[2]) != 1 || !bytes.Equal(stored[0], finalRaw) {
		return ErrEmergencyHead
	}
	if stored[2][0] == 1 {
		return nil
	}
	if stored[2][0] != 0 {
		return ErrEmergencyHead
	}
	value, err := r.funding.codec.frame(finalRaw, stored[1], []byte{1})
	if err != nil || len(value) != len(prior) {
		return ErrEmergencyHead
	}
	account, err := r.funding.codec.state.systemAccount()
	if err != nil {
		return err
	}
	return r.funding.budget().retain(account, epoch, scopedAdmissionWrite{key, value})
}

func (r *emergencyReplication) retainHistory(write scopedAdmissionWrite) error {
	account, err := r.funding.codec.state.systemAccount()
	if err != nil {
		return err
	}
	_, _, epoch, err := r.funding.args.Block.ExecutingBlock()
	if err != nil {
		return err
	}
	return r.funding.budget().retain(account, epoch, write)
}

func (r *emergencyReplication) historicalLeg(s EmergencyHeadSubject, version uint64) (*setupPhaseLeg, []byte, *emergencyHistoryEntry, error) {
	_, current, err := r.leg(s)
	if err != nil {
		return nil, nil, nil, err
	}
	if version > current.head.Version {
		return nil, nil, nil, ErrEmergencyHead
	}
	key, entry, err := r.history(s, version)
	if err != nil {
		return nil, nil, nil, err
	}
	leg, err := r.candidateLeg(&entry.candidate)
	return leg, key, entry, err
}

// ReadPreOpenEffectInventory proves the entire contiguous, exact-next token
// history from its explicitly admitted first head to the current canonical
// head. The first inactive head is itself replicated: an absent head or an
// absent first dispatch is unknown, never an empty inventory. Pending heads
// likewise deny. The chain-global retained-record bound caps the traversal.
func (r *emergencyReplication) ReadPreOpenEffectInventory(token []byte, epoch uint64, hash []byte) (*SetupOriginEffectInventory, error) {
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	_, current, err := r.leg(s)
	if err != nil || r.owner.history != r || epoch == 0 || len(hash) != r.owner.codec.hasher.Size() {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	key, err := r.owner.key(s)
	if err != nil {
		return nil, err
	}
	pendingKey, err := r.owner.heads.key("pending", key)
	if err != nil {
		return nil, err
	}
	pending, err := r.owner.heads.read(pendingKey)
	if err != nil || len(pending) != 0 {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	ctx, err := r.owner.args.Policy.CurrentEmergencyContext(s)
	if err != nil || ctx.CEBEpoch != epoch || !bytes.Equal(ctx.CEBHash, hash) {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	profile, err := r.owner.profile(current.head.Profile)
	if err != nil || current.head.Version < profile.FirstVersion ||
		current.head.Version-profile.FirstVersion >= r.funding.args.Limits.Records {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	inventory := &SetupOriginEffectInventory{Token: bytes.Clone(token), CEBHash: bytes.Clone(hash), Epoch: epoch, Effects: []SetupOriginTerminalEffect{}}
	commitment := r.owner.codec.hasher.Compute("DRWA/EMERGENCY_HISTORY/v1")
	var prior *EmergencyHead
	for version := profile.FirstVersion; ; version++ {
		leg, _, entry, e := r.historicalLeg(s, version)
		if e != nil || r.owner.checkSuccessor(entry.candidate, prior) != nil ||
			entry.candidate.context.CEBEpoch != epoch || !bytes.Equal(entry.candidate.context.CEBHash, hash) {
			return nil, keepNodeLocalFault(e, ErrEmergencyHead)
		}
		if r.prepaidRequired && !entry.prepaid {
			// A selected C9 route may not credit a legacy post-head dispatch
			// as the original transaction's precommit fanout reserve.
			return nil, ErrEmergencyHead
		}
		shards := r.owner.args.Coordinator.NumberOfShards()
		if e = completeControlFunding(r.funding, emergencyHeadCarrierClass, leg.effect, shards); e != nil {
			return nil, e
		}
		effect := SetupOriginTerminalEffect{Identity: bytes.Clone(leg.effect)}
		width := r.owner.codec.hasher.Size()
		for shard := uint32(0); shard < shards; shard++ {
			proof := entry.proofs[int(shard)*width : int(shard+1)*width]
			if bytes.Equal(proof, make([]byte, width)) {
				return nil, ErrEmergencyHead
			}
			effect.Targets = append(effect.Targets, shard)
			effect.TerminalProofs = append(effect.TerminalProofs, bytes.Clone(proof))
		}
		inventory.Effects = append(inventory.Effects, effect)
		commitment = r.owner.codec.hasher.Compute(string(bytes.Join([][]byte{commitment, leg.effect, entry.proofs}, nil)))
		prior = &entry.candidate.head
		if version == current.head.Version {
			final, _, e := r.owner.heads.final(key)
			if e != nil || !bytes.Equal(final, entry.raw) {
				return nil, keepNodeLocalFault(e, ErrEmergencyHead)
			}
			break
		}
	}
	sort.Slice(inventory.Effects, func(i, j int) bool {
		return bytes.Compare(inventory.Effects[i].Identity, inventory.Effects[j].Identity) < 0
	})
	binding, err := r.owner.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch), hash, commitment)
	if err != nil {
		return nil, err
	}
	inventory.CompleteProof = r.owner.codec.hasher.Compute(string(binding))
	return inventory, nil
}

var _ SetupPreOpenEffectInventoryReader = (*emergencyReplication)(nil)
