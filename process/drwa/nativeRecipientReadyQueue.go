package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The ready FIFO is only driven by explicit test wiring while the recipient
// route and OQ4 remain closed. Each node names one exact (head, version) wait
// queue. All records have fixed widths, including their unused link slots.
const recipientReadyPrefix = core.ProtectedKeyPrefix + "DRWA@recipientReady@experimental1@"

var recipientReadyRootKey = []byte(recipientReadyPrefix + "root")

type recipientReadyRoot struct {
	first, last []byte
	present     bool
}

type recipientReadyNode struct {
	head    []byte
	version uint64
	next    []byte
}

func recipientReadyNodeKey(id []byte) []byte {
	return append([]byte(recipientReadyPrefix+"node@"), id...)
}

func recipientReadyID(waitKey []byte, size int) ([]byte, error) {
	if size <= 0 || len(waitKey) != len(recipientWaitQueuePrefix)+size ||
		!bytes.HasPrefix(waitKey, []byte(recipientWaitQueuePrefix)) {
		return nil, vm.DRWALocalRecordFault("recipient ready identity", errRecipientPendingRecord)
	}
	return bytes.Clone(waitKey[len(recipientWaitQueuePrefix):]), nil
}

func recipientReadyRootRead(account state.UserAccountHandler, size int) (recipientReadyRoot, error) {
	var root recipientReadyRoot
	raw, _, err := account.RetrieveValue(recipientReadyRootKey)
	if err != nil {
		return root, vm.DRWALocalRecordFault("recipient ready root", err)
	}
	if len(raw) == 0 {
		return root, nil
	}
	if len(raw) != 1+2*size || raw[0] > 1 {
		return root, errRecipientPendingRecord
	}
	root.present = raw[0] == 1
	root.first, root.last = bytes.Clone(raw[1:1+size]), bytes.Clone(raw[1+size:])
	if root.present && (bytes.Equal(root.first, make([]byte, size)) || bytes.Equal(root.last, make([]byte, size))) ||
		!root.present && (!bytes.Equal(root.first, make([]byte, size)) || !bytes.Equal(root.last, make([]byte, size))) {
		return recipientReadyRoot{}, errRecipientPendingRecord
	}
	return root, nil
}

func recipientReadyNodeRead(account state.UserAccountHandler, id []byte, size int) (recipientReadyNode, error) {
	var node recipientReadyNode
	raw, _, err := account.RetrieveValue(recipientReadyNodeKey(id))
	if err != nil {
		return node, vm.DRWALocalRecordFault("recipient ready node", err)
	}
	if len(raw) != 1+2*size+8 || raw[0] > 1 {
		return node, errRecipientPendingRecord
	}
	node.head = bytes.Clone(raw[1 : 1+size])
	node.version = binary.BigEndian.Uint64(raw[1+size:])
	if raw[0] == 1 {
		node.next = bytes.Clone(raw[1+size+8:])
		if bytes.Equal(node.next, make([]byte, size)) || bytes.Equal(node.next, id) {
			return recipientReadyNode{}, errRecipientPendingRecord
		}
	} else if !bytes.Equal(raw[1+size+8:], make([]byte, size)) {
		return recipientReadyNode{}, errRecipientPendingRecord
	}
	return node, nil
}

func recipientReadyRootBytes(root recipientReadyRoot, size int) []byte {
	raw := make([]byte, 1+2*size)
	if root.present {
		raw[0] = 1
		copy(raw[1:], root.first)
		copy(raw[1+size:], root.last)
	}
	return raw
}

func recipientReadyNodeBytes(node recipientReadyNode, size int) []byte {
	raw := make([]byte, 1+2*size+8)
	copy(raw[1:], node.head)
	binary.BigEndian.PutUint64(raw[1+size:], node.version)
	if len(node.next) != 0 {
		raw[0] = 1
		copy(raw[1+size+8:], node.next)
	}
	return raw
}

func (s *recipientPendingRecords) readyEnabled(op *rollbackOperation) error {
	if s == nil || !s.EnableOQ4DestinationExemptBudget || s.budget == nil ||
		!s.budget.EnableOQ4DestinationExemptBudget || s.codec == nil || s.codec.state == nil ||
		s.codec.hasher == nil || s.budget.codec != s.codec || s.boundary == nil || op == nil {
		return vm.DRWAConfigFault("recipient ready FIFO")
	}
	return nil
}

func (s *recipientPendingRecords) saveReady(account state.UserAccountHandler, epoch uint32, key, value []byte) error {
	if err := s.budget.retainDestinationExempt(account, epoch, scopedAdmissionWrite{key: key, value: value}); err != nil {
		return recipientQueueRetentionFault("recipient ready retention", err)
	}
	return nil
}

// A retention decision made from committed counters stays deterministic;
// this node's own store failure keeps its cause and local class. The same
// source-facing budget writer serves ready nodes and waiting effects.
func recipientQueueRetentionFault(kind string, err error) error {
	if err == nil {
		return nil
	}
	switch vm.ClassOfDRWAError(err) {
	case vm.DRWAPending:
		return err
	case vm.DRWANodeLocal:
		return vm.DRWAMarkNodeLocal(err)
	default:
		if errors.Is(err, errScopedAdmission) {
			return err
		}
		return vm.DRWALocalRecordFault(kind, err)
	}
}

// promoteWait is called only by the writer that commits this exact head
// element. It performs one queue-presence read and at most one FIFO append,
// independent of the number of waiting effects. A repeated promotion is a
// no-op; it cannot wake the same queue twice.
func (s *recipientPendingRecords) promoteWait(op *rollbackOperation, epoch uint32, head []byte, version uint64) error {
	if err := s.readyEnabled(op); err != nil {
		return err
	}
	waitKey, err := recipientWaitKey(s.codec, head, version)
	if err != nil {
		return err
	}
	id, err := recipientReadyID(waitKey, s.codec.hasher.Size())
	if err != nil {
		return err
	}
	return op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return vm.DRWALocalRecordFault("recipient ready account", e)
		}
		pointer, _, e := account.RetrieveValue(waitKey)
		if e != nil {
			return vm.DRWALocalRecordFault("recipient wait pointer", e)
		}
		if len(pointer) == 0 {
			return nil
		}
		size := s.codec.hasher.Size()
		if len(pointer) != 2*size {
			return errRecipientPendingRecord
		}
		firstEmpty := bytes.Equal(pointer[:size], make([]byte, size))
		lastEmpty := bytes.Equal(pointer[size:], make([]byte, size))
		if firstEmpty != lastEmpty {
			return errRecipientPendingRecord
		}
		if firstEmpty {
			return nil
		}
		prior, _, e := account.RetrieveValue(recipientReadyNodeKey(id))
		if e != nil {
			return vm.DRWALocalRecordFault("recipient ready node", e)
		}
		if len(prior) != 0 {
			_, e = recipientReadyNodeRead(account, id, size)
			if e != nil {
				return e
			}
			root, e := recipientReadyRootRead(account, size)
			if e != nil {
				return e
			}
			if !root.present {
				return errRecipientPendingRecord
			}
			return nil
		}
		root, e := recipientReadyRootRead(account, size)
		if e != nil {
			return e
		}
		if root.present {
			tail, readErr := recipientReadyNodeRead(account, root.last, size)
			if readErr != nil {
				return readErr
			}
			if len(tail.next) != 0 {
				return errRecipientPendingRecord
			}
			tail.next = id
			if e = s.saveReady(account, epoch, recipientReadyNodeKey(root.last), recipientReadyNodeBytes(tail, size)); e != nil {
				return e
			}
		} else {
			root.first = id
		}
		root.present, root.last = true, id
		if e = s.saveReady(account, epoch, recipientReadyNodeKey(id), recipientReadyNodeBytes(recipientReadyNode{head: head, version: version}, size)); e != nil {
			return e
		}
		return s.saveReady(account, epoch, recipientReadyRootKey, recipientReadyRootBytes(root, size))
	})
}

// evaluatePromoted starts at most syntheticRecipientBlockStartW effect
// evaluations at block start. The callback must use this block's rollback
// operation for its own state and fee effects; an error aborts the caller's
// block journal. No timer or envelope arrival calls this method.
func (s *recipientPendingRecords) evaluatePromoted(op *rollbackOperation, epoch uint32, evaluate func([]byte) error) (int, error) {
	if err := s.readyEnabled(op); err != nil {
		return 0, err
	}
	if evaluate == nil {
		return 0, vm.DRWAConfigFault("recipient ready evaluator")
	}
	count := 0
	for scans := 0; scans <= syntheticRecipientBlockStartW && count < syntheticRecipientBlockStartW; scans++ {
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return count, vm.DRWALocalRecordFault("recipient ready account", err)
		}
		root, err := recipientReadyRootRead(account, s.codec.hasher.Size())
		if err != nil || !root.present {
			return count, err
		}
		node, err := recipientReadyNodeRead(account, root.first, s.codec.hasher.Size())
		if err != nil {
			return count, err
		}
		effect, err := s.popWait(op, epoch, node.head, node.version)
		if err != nil {
			return count, err
		}
		if len(effect) != 0 {
			if err = evaluate(effect); err != nil {
				switch vm.ClassOfDRWAError(err) {
				case vm.DRWAPending:
					return count, err
				case vm.DRWANodeLocal:
					return count, err
				default:
					return count, vm.DRWAConfigFault("recipient evaluation without public outcome", err)
				}
			}
			account, err = s.codec.state.systemAccount()
			if err != nil {
				return count, vm.DRWALocalRecordFault("recipient ready account", err)
			}
			current, err := s.readEffect(account, effect)
			if err != nil {
				return count, err
			}
			if current.phase == recipientEffectPending {
				waiting := false
				for _, dep := range current.dependencies {
					if dep.queued && !dep.resolved {
						waiting = true
						break
					}
				}
				if !waiting {
					return count, vm.DRWALocalRecordFault("recipient evaluation stranded", errRecipientPendingRecord)
				}
			}
			count++
			continue
		}
		if err = s.advanceReady(op, epoch, root, node); err != nil {
			return count, err
		}
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return count, vm.DRWALocalRecordFault("recipient ready account", err)
	}
	root, err := recipientReadyRootRead(account, s.codec.hasher.Size())
	if err != nil {
		return count, err
	}
	if count < syntheticRecipientBlockStartW && root.present {
		return count, errRecipientPendingRecord
	}
	return count, nil
}

func (s *recipientPendingRecords) advanceReady(op *rollbackOperation, epoch uint32, previous recipientReadyRoot, node recipientReadyNode) error {
	return op.withWrite(s.boundary, s.codec.state.accounts, func() error {
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return vm.DRWALocalRecordFault("recipient ready account", err)
		}
		current, err := recipientReadyRootRead(account, s.codec.hasher.Size())
		if err != nil {
			return err
		}
		if !current.present || !bytes.Equal(current.first, previous.first) || !bytes.Equal(current.last, previous.last) {
			return vm.DRWAContextChanged(errRecipientPendingRecord)
		}
		if len(node.next) == 0 {
			current = recipientReadyRoot{}
		} else {
			current.first = node.next
		}
		return s.saveReady(account, epoch, recipientReadyRootKey, recipientReadyRootBytes(current, s.codec.hasher.Size()))
	})
}
