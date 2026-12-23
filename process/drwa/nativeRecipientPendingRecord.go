package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
)

const recipientPendingPrefix = core.ProtectedKeyPrefix + "DRWA@recipientEffect@experimental1@"
const recipientPendingTag = "DRWA/RECIPIENT_EFFECT/experimental1"

var errRecipientPendingRecord = errors.New("invalid DRWA recipient effect record")

type recipientEffectPhase byte

const (
	recipientEffectPending recipientEffectPhase = iota
	recipientEffectApplied
	recipientEffectReturned
)

type recipientDependency struct {
	head     []byte
	version  uint64
	next     []byte // reserved same-size intrusive queue link
	queued   bool
	resolved bool // this exact head element was promoted and popped
}

type recipientPendingRecord struct {
	effect, envelopeHash, outcomeHash, originalHash []byte
	source, destination                             []byte
	origin                                          SourceReceiptCoordinates
	gasPrice, retainedUnits                         uint64
	dependencies                                    []recipientDependency
	reason                                          string
	phase                                           recipientEffectPhase
}

// The terminal result hash occupies the same space while PENDING, so a
// terminal rewrite cannot increase this item's retained-byte footprint.
func encodeRecipientPendingRecord(codec *registrationRecords, r recipientPendingRecord) ([]byte, error) {
	if codec == nil || codec.hasher == nil || len(r.effect) != codec.hasher.Size() ||
		len(r.envelopeHash) != codec.hasher.Size() || len(r.originalHash) != codec.hasher.Size() ||
		len(r.source) != len(core.SystemAccountAddress) || len(r.destination) != len(core.SystemAccountAddress) ||
		r.gasPrice == 0 || r.phase > recipientEffectReturned || len(r.dependencies) > math.MaxUint16 {
		return nil, errRecipientPendingRecord
	}
	if r.phase == recipientEffectPending && (r.retainedUnits == 0 || len(r.outcomeHash) != 0) ||
		r.phase != recipientEffectPending && len(r.outcomeHash) != codec.hasher.Size() {
		return nil, errRecipientPendingRecord
	}
	deps := make([]byte, 0, len(r.dependencies)*(codec.hasher.Size()*2+9))
	for i, d := range r.dependencies {
		if len(d.head) != codec.hasher.Size() || (len(d.next) != 0 && len(d.next) != codec.hasher.Size()) ||
			(i > 0 && bytes.Compare(r.dependencies[i-1].head, d.head) >= 0) {
			return nil, errRecipientPendingRecord
		}
		deps = append(deps, d.head...)
		deps = binary.BigEndian.AppendUint64(deps, d.version)
		if len(d.next) == 0 {
			deps = append(deps, make([]byte, codec.hasher.Size())...)
		} else {
			deps = append(deps, d.next...)
		}
		if d.resolved && !d.queued {
			return nil, errRecipientPendingRecord
		}
		flag := byte(0)
		if d.queued {
			flag |= 1
		}
		if d.resolved {
			flag |= 2
		}
		deps = append(deps, flag)
	}
	outcome := r.outcomeHash
	if r.phase == recipientEffectPending {
		outcome = make([]byte, codec.hasher.Size())
	}
	gas := binary.BigEndian.AppendUint64(nil, r.gasPrice)
	gas = binary.BigEndian.AppendUint64(gas, r.retainedUnits)
	return codec.frameBatch(true, []byte(recipientPendingTag), r.effect, r.envelopeHash, outcome, r.originalHash,
		r.source, r.destination, r.origin.appendTo(nil), gas, deps, []byte(r.reason), []byte{byte(r.phase)})
}

func decodeRecipientPendingRecord(codec *registrationRecords, effect, raw []byte) (*recipientPendingRecord, error) {
	if codec == nil || codec.hasher == nil || codec.hasher.Size() <= 0 {
		return nil, errRecipientPendingRecord
	}
	f, err := codec.unframeBatch(true, raw, 12)
	if err != nil || string(f[0]) != recipientPendingTag || !bytes.Equal(f[1], effect) || len(f[7]) != 24 || len(f[8]) != 16 ||
		len(f[9])%(codec.hasher.Size()*2+9) != 0 || len(f[11]) != 1 {
		return nil, errRecipientPendingRecord
	}
	r := &recipientPendingRecord{effect: bytes.Clone(f[1]), envelopeHash: bytes.Clone(f[2]), outcomeHash: bytes.Clone(f[3]),
		originalHash: bytes.Clone(f[4]), source: bytes.Clone(f[5]), destination: bytes.Clone(f[6]),
		origin: sourceReceiptCoordinates(f[7]), gasPrice: binary.BigEndian.Uint64(f[8]),
		retainedUnits: binary.BigEndian.Uint64(f[8][8:]), reason: string(f[10]), phase: recipientEffectPhase(f[11][0])}
	if r.phase == recipientEffectPending {
		if !bytes.Equal(r.outcomeHash, make([]byte, codec.hasher.Size())) {
			return nil, errRecipientPendingRecord
		}
		r.outcomeHash = nil
	}
	for i := 0; i < len(f[9]); i += codec.hasher.Size()*2 + 9 {
		next := bytes.Clone(f[9][i+codec.hasher.Size()+8 : i+codec.hasher.Size()*2+8])
		if bytes.Equal(next, make([]byte, codec.hasher.Size())) {
			next = nil
		}
		flag := f[9][i+codec.hasher.Size()*2+8]
		if flag > 3 {
			return nil, errRecipientPendingRecord
		}
		r.dependencies = append(r.dependencies, recipientDependency{head: bytes.Clone(f[9][i : i+codec.hasher.Size()]),
			version: binary.BigEndian.Uint64(f[9][i+codec.hasher.Size():]), next: next, queued: flag&1 != 0, resolved: flag&2 != 0})
	}
	if _, err = encodeRecipientPendingRecord(codec, *r); err != nil {
		return nil, err
	}
	return r, nil
}

func recipientPendingNext(old, next recipientPendingRecord) bool {
	if !bytes.Equal(old.effect, next.effect) || !bytes.Equal(old.envelopeHash, next.envelopeHash) ||
		!bytes.Equal(old.originalHash, next.originalHash) || !bytes.Equal(old.source, next.source) ||
		!bytes.Equal(old.destination, next.destination) || old.origin != next.origin || old.gasPrice != next.gasPrice ||
		len(old.dependencies) != len(next.dependencies) || old.reason != next.reason || next.retainedUnits > old.retainedUnits {
		return false
	}
	for i := range old.dependencies {
		if !bytes.Equal(old.dependencies[i].head, next.dependencies[i].head) || old.dependencies[i].version != next.dependencies[i].version ||
			(len(old.dependencies[i].next) != 0 && !bytes.Equal(old.dependencies[i].next, next.dependencies[i].next)) ||
			(old.dependencies[i].queued && !next.dependencies[i].queued) ||
			(old.dependencies[i].resolved && !next.dependencies[i].resolved) {
			return false
		}
	}
	if old.phase != recipientEffectPending {
		return old.phase == next.phase && bytes.Equal(old.outcomeHash, next.outcomeHash) && old.retainedUnits == next.retainedUnits
	}
	if next.phase != recipientEffectPending {
		for _, dependency := range old.dependencies {
			if !dependency.queued || !dependency.resolved {
				return false
			}
		}
	}
	return next.phase == recipientEffectPending || next.phase == recipientEffectApplied || next.phase == recipientEffectReturned
}

// recipientPendingRecords is only an operation-journal writer. OQ4's switch
// defaults off. An enabled test must supply the budget owner that accounts
// for exempt destination count, bytes and rate; nil cannot bypass it.
type recipientPendingRecords struct {
	codec                            *registrationRecords
	boundary                         *RollbackContainment
	EnableOQ4DestinationExemptBudget bool
	budget                           *scopedAdmissionRecords
}

func (s *recipientPendingRecords) write(op *rollbackOperation, epoch uint32, next recipientPendingRecord) error {
	if s == nil || !s.EnableOQ4DestinationExemptBudget || s.budget == nil ||
		!s.budget.EnableOQ4DestinationExemptBudget || s.codec == nil || s.codec.state == nil ||
		s.budget.codec != s.codec || s.boundary == nil || op == nil {
		return vm.DRWAConfigFault("OQ4 destination exempt budget disabled")
	}
	encoded, err := encodeRecipientPendingRecord(s.codec, next)
	if err != nil {
		return err
	}
	return op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return vm.DRWALocalRecordFault("recipient system account", err)
		}
		key := append([]byte(recipientPendingPrefix), next.effect...)
		prior, _, err := account.RetrieveValue(key)
		if err != nil {
			return vm.DRWALocalRecordFault("recipient effect read", err)
		}
		if len(prior) != 0 {
			old, err := decodeRecipientPendingRecord(s.codec, next.effect, prior)
			if err != nil {
				return err
			}
			if !recipientPendingNext(*old, next) {
				return errRecipientPendingRecord
			}
			if bytes.Equal(prior, encoded) {
				return nil
			}
		} else if next.phase != recipientEffectPending {
			return errRecipientPendingRecord
		}
		if err = s.budget.retainDestinationExempt(account, epoch, scopedAdmissionWrite{key: key, value: encoded}); err != nil {
			return recipientQueueRetentionFault("recipient exempt budget", err)
		}
		return nil
	})
}
