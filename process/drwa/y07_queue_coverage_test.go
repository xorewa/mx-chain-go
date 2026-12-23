package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func y07CoverageQueue(t *testing.T) (*qualScopedFixture, *recipientPendingRecords, *RollbackContainment) {
	t.Helper()
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err = f.store.Commit()
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
		EnableOQ4DestinationExemptBudget: true}
	return f, owner, boundary
}

func y07CoveragePending(owner *recipientPendingRecords, effect, head []byte) recipientPendingRecord {
	return recipientPendingRecord{effect: effect, envelopeHash: owner.codec.hasher.Compute("envelope"),
		originalHash: owner.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
		destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
		gasPrice: 1, retainedUnits: 100, dependencies: []recipientDependency{{head: head, version: 7}},
		reason: "CLASSIFICATION", phase: recipientEffectPending}
}

func TestY07AppendWaitRefusesEncodedQueueFaultsWithoutStateChange(t *testing.T) {
	for _, mode := range []string{
		"disabled", "bad_head", "missing_effect", "unmatched_dependency", "already_queued",
		"pointer_read_fault", "duplicate_pointer", "tail_missing", "tail_unqueued",
	} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("test wait head")
			effect := owner.codec.hasher.Compute("test wait effect")
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			if mode != "missing_effect" {
				record := y07CoveragePending(owner, effect, head)
				switch mode {
				case "unmatched_dependency":
					record.dependencies[0].head = owner.codec.hasher.Compute("other dependency")
				case "already_queued":
					record.dependencies[0].queued = true
				}
				err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, owner.write(op, 10, record)
				})
				require.NoError(t, err)
			}
			if mode == "duplicate_pointer" {
				qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			}
			if mode == "tail_missing" || mode == "tail_unqueued" {
				tail := owner.codec.hasher.Compute("tail effect")
				if mode == "tail_unqueued" {
					record := y07CoveragePending(owner, tail, head)
					err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
						return nil, owner.write(op, 10, record)
					})
					require.NoError(t, err)
				}
				qualRecordPut(t, f.store, waitKey, append(bytes.Clone(tail), tail...))
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			cause := errRecipientPendingRecord
			wantClass := vm.DRWADeterministic
			if mode == "disabled" {
				owner.EnableOQ4DestinationExemptBudget = false
				wantClass = vm.DRWANodeLocal
				cause = nil
			}
			if mode == "pointer_read_fault" {
				cause = errors.New("synthetic queue-pointer store fault")
				fault := &y07PendingFaultAccounts{AccountsAdapter: f.store, key: waitKey, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			callHead := head
			if mode == "bad_head" {
				callHead = []byte("short")
			}
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.appendWait(op, 10, effect, callHead, 7)
			})
			require.Error(t, err)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

type y07CoverageAccountFault struct {
	state.AccountsAdapter
	cause error
}

func (a *y07CoverageAccountFault) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	return nil, a.cause
}

// The existing fault account wraps a loaded account to intercept one key.
// Unwrap it when saving an earlier queue record so a later pointer fault is
// actually reached and its original cause remains observable.
type y07CoverageFaultAccounts struct{ y07PendingFaultAccounts }

func (a *y07CoverageFaultAccounts) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*y07PendingFaultAccount); ok {
		return a.AccountsAdapter.SaveAccount(wrapped.UserAccountHandler)
	}
	return a.AccountsAdapter.SaveAccount(account)
}

func TestY07EvaluatePromotedRefusesEncodedQueueFaultsWithoutStateChange(t *testing.T) {
	for _, mode := range []string{
		"disabled", "nil_evaluator", "account_read_fault", "malformed_ready_node",
		"malformed_wait_pointer", "malformed_post_eval_effect",
	} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("promoted coverage head")
			effect := owner.codec.hasher.Compute("promoted coverage effect")
			err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				if e := owner.write(op, 10, y07CoveragePending(owner, effect, head)); e != nil {
					return nil, e
				}
				if e := owner.appendWait(op, 10, effect, head, 7); e != nil {
					return nil, e
				}
				return nil, owner.promoteWait(op, 10, head, 7)
			})
			require.NoError(t, err)
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			id, err := recipientReadyID(waitKey, owner.codec.hasher.Size())
			require.NoError(t, err)
			switch mode {
			case "malformed_ready_node":
				qualRecordPut(t, f.store, recipientReadyNodeKey(id), []byte{2})
			case "malformed_wait_pointer":
				qualRecordPut(t, f.store, waitKey, []byte{2})
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			cause := errRecipientPendingRecord
			wantClass := vm.DRWADeterministic
			if mode == "disabled" {
				owner.EnableOQ4DestinationExemptBudget = false
				cause = nil
				wantClass = vm.DRWANodeLocal
			}
			if mode == "nil_evaluator" {
				cause = nil
				wantClass = vm.DRWANodeLocal
			}
			if mode == "account_read_fault" {
				cause = errors.New("synthetic ready-account store fault")
				fault := &y07CoverageAccountFault{AccountsAdapter: f.store, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			var count int
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var evaluator func([]byte) error
				if mode != "nil_evaluator" {
					evaluator = func(got []byte) error {
						require.Equal(t, effect, got)
						if mode == "malformed_post_eval_effect" {
							qualRecordPut(t, f.store, append([]byte(recipientPendingPrefix), got...), []byte{2})
						}
						return nil
					}
				}
				var e error
				count, e = owner.evaluatePromoted(op, 10, evaluator)
				return nil, e
			})
			require.Zero(t, count)
			require.Error(t, err)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestY07PopWaitRefusesEncodedQueueAndStoreFaultsWithoutStateChange(t *testing.T) {
	for _, mode := range []string{
		"disabled", "bad_head", "account_read_fault", "pointer_read_fault", "missing_effect",
		"effect_not_queued", "effect_write_fault", "pointer_write_fault",
	} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("pop coverage head")
			effect := owner.codec.hasher.Compute("pop coverage effect")
			err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				if e := owner.write(op, 10, y07CoveragePending(owner, effect, head)); e != nil {
					return nil, e
				}
				return nil, owner.appendWait(op, 10, effect, head, 7)
			})
			require.NoError(t, err)
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			effectKey := append([]byte(recipientPendingPrefix), effect...)
			switch mode {
			case "missing_effect":
				missing := owner.codec.hasher.Compute("missing queued effect")
				qualRecordPut(t, f.store, waitKey, append(bytes.Clone(missing), missing...))
			case "effect_not_queued":
				record := y07CoveragePending(owner, effect, head)
				raw, e := encodeRecipientPendingRecord(owner.codec, record)
				require.NoError(t, e)
				qualRecordPut(t, f.store, effectKey, raw)
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			cause := errRecipientPendingRecord
			wantClass := vm.DRWADeterministic
			if mode == "disabled" {
				owner.EnableOQ4DestinationExemptBudget = false
				cause = nil
				wantClass = vm.DRWANodeLocal
			}
			if mode == "account_read_fault" {
				cause = errors.New("synthetic pop-account store fault")
				fault := &y07CoverageAccountFault{AccountsAdapter: f.store, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			if mode == "pointer_read_fault" || mode == "effect_write_fault" || mode == "pointer_write_fault" {
				cause = errors.New("synthetic pop queue store fault")
				key := waitKey
				write := mode != "pointer_read_fault"
				if mode == "effect_write_fault" {
					key = effectKey
				}
				fault := &y07CoverageFaultAccounts{y07PendingFaultAccounts{AccountsAdapter: f.store, key: key, cause: cause, write: write}}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			callHead := head
			if mode == "bad_head" {
				callHead = []byte("short")
			}
			var popped []byte
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var e error
				popped, e = owner.popWait(op, 10, callHead, 7)
				return nil, e
			})
			require.Error(t, err)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
			if mode != "effect_write_fault" && mode != "pointer_write_fault" {
				require.Empty(t, popped)
			}
		})
	}
}

func TestY07PromoteWaitRefusesInputAndStoreFaultsWithoutStateChange(t *testing.T) {
	for _, mode := range []string{
		"disabled", "bad_head", "account_read_fault", "wait_pointer_read_fault", "ready_node_read_fault",
	} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("promotion coverage head")
			effect := owner.codec.hasher.Compute("promotion coverage effect")
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			id, err := recipientReadyID(waitKey, owner.codec.hasher.Size())
			require.NoError(t, err)
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			_, err = f.store.Commit()
			require.NoError(t, err)
			cause := errRecipientPendingRecord
			wantClass := vm.DRWADeterministic
			if mode == "disabled" {
				owner.EnableOQ4DestinationExemptBudget = false
				cause = nil
				wantClass = vm.DRWANodeLocal
			}
			if mode == "account_read_fault" {
				cause = errors.New("synthetic promote-account store fault")
				fault := &y07CoverageAccountFault{AccountsAdapter: f.store, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			if mode == "wait_pointer_read_fault" || mode == "ready_node_read_fault" {
				cause = errors.New("synthetic promote-key store fault")
				key := waitKey
				if mode == "ready_node_read_fault" {
					key = recipientReadyNodeKey(id)
				}
				fault := &y07PendingFaultAccounts{AccountsAdapter: f.store, key: key, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
				wantClass = vm.DRWANodeLocal
			}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			callHead := head
			if mode == "bad_head" {
				callHead = []byte("short")
			}
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.promoteWait(op, 10, callHead, 7)
			})
			require.Error(t, err)
			if cause != nil {
				require.ErrorIs(t, err, cause)
			}
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestY07EvaluateReadyQueuePreservesEncodedQueueOnRefusal(t *testing.T) {
	for _, mode := range []string{"nil_evaluator", "empty_queue", "bad_pointer", "callback_refusal"} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("ready evaluation head")
			effect := owner.codec.hasher.Compute("ready evaluation effect")
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			if mode == "callback_refusal" {
				err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					if e := owner.write(op, 10, y07CoveragePending(owner, effect, head)); e != nil {
						return nil, e
					}
					return nil, owner.appendWait(op, 10, effect, head, 7)
				})
				require.NoError(t, err)
			}
			if mode == "bad_pointer" {
				qualRecordPut(t, f.store, waitKey, []byte{2})
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			cause := errRecipientPendingRecord
			wantClass := vm.DRWADeterministic
			if mode == "nil_evaluator" {
				cause = nil
				wantClass = vm.DRWANodeLocal
			}
			if mode == "callback_refusal" {
				cause = errors.New("synthetic evaluator refused")
			}
			var count int
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var callback func([]byte) error
				if mode != "nil_evaluator" {
					callback = func(got []byte) error {
						require.Equal(t, effect, got)
						if mode == "callback_refusal" {
							return cause
						}
						return nil
					}
				}
				var e error
				count, e = owner.evaluateReadyQueue(op, 10, head, 7, callback)
				return nil, e
			})
			require.Zero(t, count)
			if mode == "empty_queue" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				if cause != nil {
					require.ErrorIs(t, err, cause)
				}
				require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			}
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestY07AdvanceReadyRefusesChangedOrUnreadableRoot(t *testing.T) {
	for _, mode := range []string{"account_read_fault", "root_read_fault", "changed_previous"} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("advance coverage head")
			effect := owner.codec.hasher.Compute("advance coverage effect")
			err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				if e := owner.write(op, 10, y07CoveragePending(owner, effect, head)); e != nil {
					return nil, e
				}
				if e := owner.appendWait(op, 10, effect, head, 7); e != nil {
					return nil, e
				}
				return nil, owner.promoteWait(op, 10, head, 7)
			})
			require.NoError(t, err)
			_, err = f.store.Commit()
			require.NoError(t, err)
			account, err := owner.codec.state.systemAccount()
			require.NoError(t, err)
			previous, err := recipientReadyRootRead(account, owner.codec.hasher.Size())
			require.NoError(t, err)
			require.True(t, previous.present)
			node, err := recipientReadyNodeRead(account, previous.first, owner.codec.hasher.Size())
			require.NoError(t, err)
			cause := errRecipientPendingRecord
			if mode == "changed_previous" {
				previous.first = owner.codec.hasher.Compute("different ready identity")
			} else if mode == "account_read_fault" {
				cause = errors.New("synthetic advance-account store fault")
				fault := &y07CoverageAccountFault{AccountsAdapter: f.store, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
			} else {
				cause = errors.New("synthetic advance-root store fault")
				fault := &y07PendingFaultAccounts{AccountsAdapter: f.store, key: recipientReadyRootKey, cause: cause}
				owner.codec.state.accounts = fault
				boundary, err = NewRollbackContainment(fault)
				require.NoError(t, err)
				owner.boundary = boundary
			}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.advanceReady(op, 10, previous, node)
			})
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestY07PendingDecoderRefusesCanonicalFramesWithBadContent(t *testing.T) {
	for _, mode := range []string{"nonzero_pending_outcome", "invalid_dependency_flag", "zero_gas_price"} {
		t.Run(mode, func(t *testing.T) {
			f, owner, boundary := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("decoder coverage head")
			effect := owner.codec.hasher.Compute("decoder coverage effect")
			err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.write(op, 10, y07CoveragePending(owner, effect, head))
			})
			require.NoError(t, err)
			account, err := owner.codec.state.systemAccount()
			require.NoError(t, err)
			key := append([]byte(recipientPendingPrefix), effect...)
			raw, _, err := account.RetrieveValue(key)
			require.NoError(t, err)
			fields, err := owner.codec.unframeBatch(true, raw, 12)
			require.NoError(t, err)
			switch mode {
			case "nonzero_pending_outcome":
				fields[3] = owner.codec.hasher.Compute("forbidden pending outcome")
			case "invalid_dependency_flag":
				fields[9][len(fields[9])-1] = 4
			case "zero_gas_price":
				copy(fields[8][:8], make([]byte, 8))
			}
			raw, err = owner.codec.frameBatch(true, fields...)
			require.NoError(t, err)
			qualRecordPut(t, f.store, key, raw)
			_, err = f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			account, err = owner.codec.state.systemAccount()
			require.NoError(t, err)
			_, err = owner.readEffect(account, effect)
			require.ErrorIs(t, err, errRecipientPendingRecord)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestY07SaveEffectSeparatesInvalidEncodingAndRetentionRefusal(t *testing.T) {
	for _, mode := range []string{"invalid_encoding", "retention_refusal"} {
		t.Run(mode, func(t *testing.T) {
			f, owner, _ := y07CoverageQueue(t)
			head := owner.codec.hasher.Compute("save coverage head")
			effect := owner.codec.hasher.Compute("save coverage effect")
			record := y07CoveragePending(owner, effect, head)
			want := errRecipientPendingRecord
			if mode == "invalid_encoding" {
				record.gasPrice = 0
			} else {
				qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), []byte{2})
				want = errScopedAdmission
			}
			_, err := f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			account, err := owner.codec.state.systemAccount()
			require.NoError(t, err)
			err = owner.saveEffect(account, 10, &record)
			require.ErrorIs(t, err, want)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestY07WaitKeyRefusesTooSmallPinnedRecordBound(t *testing.T) {
	_, owner, _ := y07CoverageQueue(t)
	head := owner.codec.hasher.Compute("bounded wait head")
	owner.codec.maxBytes = 1 // synthetic invalid bound; no production value selected
	_, err := recipientWaitKey(owner.codec, head, 7)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}
