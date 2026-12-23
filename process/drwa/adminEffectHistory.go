package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// Experimental bounded history for Q8b. The protected head is created with
// registration, never inferred from an empty open-effect set. Entries are
// linked by their immutable origin identities; the head advances in the same
// native journal as Open. Fixed-width proof slots are reserved at admission.
const adminHistoryPrefix = core.ProtectedKeyPrefix + "DRWA@adminHistory@"

func (a *AdminEffects) historyHeadKey(token []byte) []byte {
	return append([]byte(adminHistoryPrefix+"head@"), token...)
}

func (a *AdminEffects) historyEntryKey(effect []byte) []byte {
	return adminHistoryEntryKey(effect)
}

func adminHistoryEntryKey(effect []byte) []byte {
	return append([]byte(adminHistoryPrefix+"entry@"), effect...)
}

func (a *AdminEffects) historyHead(account state.UserAccountHandler, token []byte) (uint64, []byte, error) {
	raw, _, err := account.RetrieveValue(a.historyHeadKey(token))
	width := a.codec.hasher.Size()
	if err != nil {
		return 0, nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	} else if len(raw) != 8+width {
		return 0, nil, ErrInvalidAdminEffect
	}
	count, last := binary.BigEndian.Uint64(raw), raw[8:]
	if count > a.args.Limits.Records || (count == 0) != bytes.Equal(last, make([]byte, width)) {
		return 0, nil, ErrInvalidAdminEffect
	}
	return count, last, nil
}

func (a *AdminEffects) initializeHistory(token []byte) error {
	account, err := a.codec.state.systemAccount()
	if err != nil {
		return err
	}
	key := a.historyHeadKey(token)
	old, _, err := account.RetrieveValue(key)
	if err != nil {
		return keepNodeLocalFault(err, ErrInvalidAdminEffect)
	} else if len(old) != 0 {
		return ErrInvalidAdminEffect
	}
	_, _, epoch, err := a.args.Block.ExecutingBlock()
	if err != nil {
		return err
	}
	return a.budget().retain(account, epoch, scopedAdmissionWrite{key, make([]byte, 8+a.codec.hasher.Size())})
}

// An entry binds the original effect commitment and exact leg order. Each
// slot is credited only with the final result identity and exact applied item
// observed by Acknowledge. Multiple legs to one shard are grouped by the
// reader, not silently collapsed on write.
func (a *AdminEffects) historyOpen(o *OpenAdminEffect, legs []AdminEffectLeg) ([]scopedAdmissionWrite, error) {
	account, err := a.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	count, last, err := a.historyHead(account, o.TokenID)
	if err != nil || count >= a.args.Limits.Records {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	}
	key := a.historyEntryKey(o.EffectID)
	old, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	} else if len(old) != 0 {
		return nil, ErrInvalidAdminEffect
	}
	targets := make([]byte, 0, 4*len(legs))
	for _, leg := range legs {
		targets = binary.BigEndian.AppendUint32(targets, leg.Shard)
	}
	entry, err := a.codec.frame(o.TokenID, o.EffectID, last, o.Commitment, targets, make([]byte, len(legs)*a.codec.hasher.Size()))
	if err != nil {
		return nil, err
	}
	head := binary.BigEndian.AppendUint64(nil, count+1)
	return []scopedAdmissionWrite{{key, entry}, {a.historyHeadKey(o.TokenID), append(head, o.EffectID...)}}, nil
}

func (a *AdminEffects) historyEntry(account state.UserAccountHandler, token, effect []byte) ([][]byte, error) {
	raw, _, err := account.RetrieveValue(a.historyEntryKey(effect))
	if err != nil {
		return nil, err
	}
	return decodeAdminHistoryEntry(a.codec, raw, token, effect)
}

func decodeAdminHistoryEntry(codec *registrationRecords, raw, token, effect []byte) ([][]byte, error) {
	fields, err := codec.unframe(raw, 6)
	width := codec.hasher.Size()
	if err != nil {
		return nil, errors.Join(ErrInvalidAdminEffect, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(fields[0], token) || !bytes.Equal(fields[1], effect) ||
		len(fields[2]) != width || len(fields[3]) != width || len(fields[4]) == 0 ||
		len(fields[4])%4 != 0 || len(fields[4])/4 > maxCarrierLegs || len(fields[5]) != len(fields[4])/4*width {
		return nil, ErrInvalidAdminEffect
	}
	return fields, nil
}

func (a *AdminEffects) historyAcknowledge(account state.UserAccountHandler, o *OpenAdminEffect, leg uint32, target uint32, origin, key, applied []byte) ([]byte, error) {
	fields, err := a.historyEntry(account, o.TokenID, o.EffectID)
	width := a.codec.hasher.Size()
	if err != nil || !bytes.Equal(fields[3], o.Commitment) || len(fields[4])/4 != int(o.Legs) ||
		binary.BigEndian.Uint32(fields[4][4*leg:]) != target || len(origin) != width {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	}
	slot := fields[5][int(leg)*width : int(leg+1)*width]
	if !bytes.Equal(slot, make([]byte, width)) {
		return nil, ErrInvalidAdminEffect
	}
	commitment, err := a.historyAppliedCommitment(o.EffectID, o.Commitment, leg, target, origin, key, applied)
	if err != nil {
		return nil, err
	}
	copy(slot, commitment)
	return a.codec.frame(fields...)
}

// historyAppliedCommitment is the exact existing acknowledgment-history
// commitment, shared with the read-only finalized-reference completion owner.
func (a *AdminEffects) historyAppliedCommitment(effect, openCommitment []byte, leg, target uint32, origin, key, applied []byte) ([]byte, error) {
	return registrationAppliedHistoryCommitment(a.codec, effect, openCommitment, leg, target, origin, key, applied)
}

// This is the existing history commitment, shared with the original
// registration source's retention-only identity. It grants no terminality.
func registrationAppliedHistoryCommitment(codec *registrationRecords, effect, openCommitment []byte, leg, target uint32, origin, key, applied []byte) ([]byte, error) {
	proof, err := codec.frame([]byte("DRWA/ADMIN_HISTORY/APPLIED/v1"), effect, openCommitment,
		binary.BigEndian.AppendUint32(nil, leg), binary.BigEndian.AppendUint32(nil, target), origin, key, codec.hasher.Compute(string(applied)))
	if err != nil {
		return nil, err
	}
	return codec.hasher.Compute(string(proof)), nil
}

// ReadPreOpenEffectInventory reconstructs the complete history from the
// native registration head. There is no API for supplying a list or creating
// a terminal item. A missing entry, live leg, or missing proof refuses OPEN.
func (a *AdminEffects) ReadPreOpenEffectInventory(token []byte, epoch uint64, hash []byte) (*SetupOriginEffectInventory, error) {
	if a == nil || a.open == nil || a.args.Shards == 0 || epoch == 0 || len(hash) != a.codec.hasher.Size() {
		return nil, ErrInvalidAdminEffect
	}
	account, _, set, err := a.open.load(token)
	if err != nil || set.count != 0 {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	}
	actualEpoch, phase, _, err := lifecycleSealRead(a.codec, account, token)
	if err != nil || actualEpoch != epoch || phase != "SETUP_SEALED" && phase != "OPEN" {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	}
	current, err := lifecycleSealCEB(a.codec, account, token, epoch)
	if err != nil || !bytes.Equal(current, hash) {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	}
	identity, err := a.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch))
	if err != nil {
		return nil, err
	}
	body, _, err := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrInvalidAdminEffect)
	} else if len(body) == 0 || len(body) > a.codec.maxBytes || !bytes.Equal(a.codec.hasher.Compute(string(body)), hash) {
		return nil, ErrInvalidAdminEffect
	}
	count, last, err := a.historyHead(account, token)
	if err != nil {
		return nil, err
	}
	inventory := &SetupOriginEffectInventory{Token: bytes.Clone(token), Epoch: epoch, CEBHash: bytes.Clone(hash), Effects: []SetupOriginTerminalEffect{}}
	width := a.codec.hasher.Size()
	zero := make([]byte, width)
	commitment := a.codec.hasher.Compute("DRWA/ADMIN_HISTORY/v1")
	for i := uint64(0); i < count; i++ {
		if bytes.Equal(last, zero) {
			return nil, ErrInvalidAdminEffect
		}
		fields, e := a.historyEntry(account, token, last)
		if e != nil {
			return nil, e
		}
		legs := len(fields[4]) / 4
		funding, e := a.args.Funding.Read(AdminEffectCarrierClass, last)
		if e != nil || funding == nil || funding.Phase != CarrierTerminal || int(funding.Legs) != legs {
			return nil, keepNodeLocalFault(e, ErrInvalidAdminEffect)
		}
		open, e := a.Read(last)
		if e != nil || open != nil {
			return nil, keepNodeLocalFault(e, ErrInvalidAdminEffect)
		}
		effect := SetupOriginTerminalEffect{Identity: bytes.Clone(last)}
		for j := 0; j < legs; j++ {
			target := binary.BigEndian.Uint32(fields[4][j*4:])
			proof := fields[5][j*width : (j+1)*width]
			n := len(effect.Targets)
			if target >= a.args.Shards || !funding.HasOutcome(uint32(j)) || bytes.Equal(proof, zero) || n > 0 && target < effect.Targets[n-1] {
				return nil, ErrInvalidAdminEffect
			}
			if n > 0 && target == effect.Targets[n-1] {
				effect.TerminalProofs[n-1] = a.codec.hasher.Compute(string(append(bytes.Clone(effect.TerminalProofs[n-1]), proof...)))
			} else {
				effect.Targets = append(effect.Targets, target)
				effect.TerminalProofs = append(effect.TerminalProofs, bytes.Clone(proof))
			}
		}
		inventory.Effects = append(inventory.Effects, effect)
		entry, e := a.codec.frame(fields...)
		if e != nil {
			return nil, e
		}
		commitment = a.codec.hasher.Compute(string(append(bytes.Clone(commitment), a.codec.hasher.Compute(string(entry))...)))
		last = fields[2]
	}
	if !bytes.Equal(last, zero) {
		return nil, ErrInvalidAdminEffect
	}
	sort.Slice(inventory.Effects, func(i, j int) bool {
		return bytes.Compare(inventory.Effects[i].Identity, inventory.Effects[j].Identity) < 0
	})
	binding, err := a.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch), hash,
		binary.BigEndian.AppendUint32(nil, a.args.Shards), binary.BigEndian.AppendUint64(nil, count), commitment)
	if err != nil {
		return nil, err
	}
	inventory.CompleteProof = a.codec.hasher.Compute(string(binding))
	return inventory, nil
}

var _ SetupPreOpenEffectInventoryReader = (*AdminEffects)(nil)
