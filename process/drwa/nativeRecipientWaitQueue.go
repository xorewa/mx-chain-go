package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

const recipientWaitQueuePrefix = core.ProtectedKeyPrefix + "DRWA@recipientWait@experimental1@"

// Synthetic test limit only. A production W needs measured admission under
// entry 254 R2 and the route remains closed until that choice is installed.
const syntheticRecipientBlockStartW = 4

// evaluateReadyQueue bounds one test-wired block-start pass. Its callback
// owns the actual evaluation, fee booking and terminal result; a callback
// error must abort the containing block journal, including every pop.
func (s *recipientPendingRecords) evaluateReadyQueue(op *rollbackOperation, epoch uint32,
	head []byte, version uint64, evaluate func([]byte) error) (int, error) {
	if evaluate == nil {
		return 0, vm.DRWAConfigFault("recipient block-start evaluator")
	}
	count := 0
	for count < syntheticRecipientBlockStartW {
		effect, err := s.popWait(op, epoch, head, version)
		if err != nil {
			return count, err
		}
		if len(effect) == 0 {
			return count, nil
		}
		if err = evaluate(effect); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func recipientWaitKey(codec *registrationRecords, head []byte, version uint64) ([]byte, error) {
	if codec == nil || codec.hasher == nil {
		return nil, vm.DRWAConfigFault("recipient wait key")
	}
	if len(head) != codec.hasher.Size() {
		return nil, errRecipientPendingRecord
	}
	raw, err := codec.frameBatch(true, []byte("DRWA/RECIPIENT_WAIT/experimental1"), head, certificateNumber(version))
	if err != nil {
		return nil, err
	}
	return append([]byte(recipientWaitQueuePrefix), codec.hasher.Compute(string(raw))...), nil
}

func recipientDependencyIndex(r *recipientPendingRecord, head []byte, version uint64) int {
	if r == nil {
		return -1
	}
	for i, d := range r.dependencies {
		if bytes.Equal(d.head, head) && d.version == version {
			return i
		}
	}
	return -1
}

func (s *recipientPendingRecords) readEffect(account state.UserAccountHandler, effect []byte) (*recipientPendingRecord, error) {
	if s == nil || s.codec == nil || s.codec.hasher == nil {
		return nil, vm.DRWAConfigFault("recipient effect reader")
	}
	if len(effect) != s.codec.hasher.Size() {
		return nil, errRecipientPendingRecord
	}
	key := append([]byte(recipientPendingPrefix), effect...)
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("recipient queued effect", err)
	}
	if len(raw) == 0 {
		return nil, errRecipientPendingRecord
	}
	r, err := decodeRecipientPendingRecord(s.codec, effect, raw)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *recipientPendingRecords) saveEffect(account state.UserAccountHandler, epoch uint32, r *recipientPendingRecord) error {
	if s == nil || s.codec == nil || s.budget == nil || r == nil {
		return vm.DRWAConfigFault("recipient queue writer")
	}
	raw, err := encodeRecipientPendingRecord(s.codec, *r)
	if err != nil {
		return err
	}
	key := append([]byte(recipientPendingPrefix), r.effect...)
	if err = s.budget.retainDestinationExempt(account, epoch, scopedAdmissionWrite{key: key, value: raw}); err != nil {
		return recipientQueueRetentionFault("recipient queue retention", err)
	}
	return nil
}

// appendWait appends one effect to the exact (head, version) queue in O(1)
// reads and writes. The link is inside the effect's fixed-size PENDING item.
// It runs in the same rollback operation as the effect creation.
func (s *recipientPendingRecords) appendWait(op *rollbackOperation, epoch uint32, effect, head []byte, version uint64) error {
	if s == nil || !s.EnableOQ4DestinationExemptBudget || s.budget == nil || !s.budget.EnableOQ4DestinationExemptBudget ||
		s.codec == nil || s.codec.state == nil || s.budget.codec != s.codec || s.boundary == nil || op == nil {
		return vm.DRWAConfigFault("recipient wait queue")
	}
	key, err := recipientWaitKey(s.codec, head, version)
	if err != nil {
		return err
	}
	return op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return vm.DRWALocalRecordFault("recipient queue account", e)
		}
		r, e := s.readEffect(account, effect)
		if e != nil {
			return e
		}
		index := recipientDependencyIndex(r, head, version)
		if r.phase != recipientEffectPending || index < 0 || r.dependencies[index].queued || r.dependencies[index].resolved {
			return errRecipientPendingRecord
		}
		pointer, _, e := account.RetrieveValue(key)
		if e != nil {
			return vm.DRWALocalRecordFault("recipient queue pointer", e)
		}
		first, last := effect, effect
		if len(pointer) != 0 {
			if len(pointer) != 2*s.codec.hasher.Size() {
				return errRecipientPendingRecord
			}
			first = bytes.Clone(pointer[:s.codec.hasher.Size()])
			last = bytes.Clone(pointer[s.codec.hasher.Size():])
			if bytes.Equal(last, effect) || bytes.Equal(first, make([]byte, len(first))) {
				return errRecipientPendingRecord
			}
			tail, e := s.readEffect(account, last)
			if e != nil {
				return e
			}
			i := recipientDependencyIndex(tail, head, version)
			if i < 0 || !tail.dependencies[i].queued || len(tail.dependencies[i].next) != 0 {
				return errRecipientPendingRecord
			}
			tail.dependencies[i].next = bytes.Clone(effect)
			if e = s.saveEffect(account, epoch, tail); e != nil {
				return e
			}
		}
		r.dependencies[index].queued = true
		if e = s.saveEffect(account, epoch, r); e != nil {
			return e
		}
		p := append(bytes.Clone(first), effect...)
		if e = s.budget.retainDestinationExempt(account, epoch, scopedAdmissionWrite{key: key, value: p}); e != nil {
			return recipientQueueRetentionFault("recipient queue pointer write", e)
		}
		return nil
	})
}

// popWait removes the oldest effect after the exact head element is promoted.
// A caller must evaluate and book its prepaid gas in this same block journal;
// a failed evaluation must roll the pop back with the block. No timer calls it.
func (s *recipientPendingRecords) popWait(op *rollbackOperation, epoch uint32, head []byte, version uint64) ([]byte, error) {
	if s == nil || !s.EnableOQ4DestinationExemptBudget || s.budget == nil || !s.budget.EnableOQ4DestinationExemptBudget ||
		s.codec == nil || s.codec.state == nil || s.budget.codec != s.codec || s.boundary == nil || op == nil {
		return nil, vm.DRWAConfigFault("recipient wait queue")
	}
	key, err := recipientWaitKey(s.codec, head, version)
	if err != nil {
		return nil, err
	}
	var effect []byte
	err = op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return vm.DRWALocalRecordFault("recipient queue account", e)
		}
		pointer, _, e := account.RetrieveValue(key)
		if e != nil {
			return vm.DRWALocalRecordFault("recipient queue pointer", e)
		}
		if len(pointer) == 0 {
			return nil
		}
		if len(pointer) != 2*s.codec.hasher.Size() {
			return errRecipientPendingRecord
		}
		first, last := pointer[:s.codec.hasher.Size()], pointer[s.codec.hasher.Size():]
		firstEmpty := bytes.Equal(first, make([]byte, len(first)))
		lastEmpty := bytes.Equal(last, make([]byte, len(last)))
		if firstEmpty != lastEmpty {
			return errRecipientPendingRecord
		}
		if firstEmpty {
			return nil
		}
		r, e := s.readEffect(account, first)
		if e != nil {
			return e
		}
		i := recipientDependencyIndex(r, head, version)
		if i < 0 || !r.dependencies[i].queued || r.dependencies[i].resolved {
			return errRecipientPendingRecord
		}
		effect = bytes.Clone(first)
		next := r.dependencies[i].next
		r.dependencies[i].resolved = true
		if e = s.saveEffect(account, epoch, r); e != nil {
			return e
		}
		newPointer := make([]byte, len(pointer))
		if len(next) != 0 {
			copy(newPointer, next)
			copy(newPointer[s.codec.hasher.Size():], last)
		}
		if e = s.budget.retainDestinationExempt(account, epoch, scopedAdmissionWrite{key: key, value: newPointer}); e != nil {
			return recipientQueueRetentionFault("recipient queue pointer write", e)
		}
		return nil
	})
	return effect, err
}
