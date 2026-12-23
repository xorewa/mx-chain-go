package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestY08PromotedRecipientQueuesAreDurableFIFOAndBounded(t *testing.T) {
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
	heads := [][]byte{f.records.codec.hasher.Compute("first-head"), f.records.codec.hasher.Compute("second-head")}
	var expected [][]byte
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		// The second queue is promoted first, so it must be consumed first.
		for queue := 1; queue >= 0; queue-- {
			for i := 0; i < 3; i++ {
				effect := f.records.codec.hasher.Compute(string([]byte{byte(queue), byte(i)}))
				expected = append(expected, effect)
				r := recipientPendingRecord{effect: effect, envelopeHash: f.records.codec.hasher.Compute("envelope"),
					originalHash: f.records.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
					destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
					gasPrice: 1, retainedUnits: 100, // synthetic fixture units only
					dependencies: []recipientDependency{{head: heads[queue], version: uint64(7 + queue)}},
					reason:       "CLASSIFICATION", phase: recipientEffectPending}
				if e := owner.write(op, 10, r); e != nil {
					return nil, e
				}
				if e := owner.appendWait(op, 10, effect, heads[queue], uint64(7+queue)); e != nil {
					return nil, e
				}
			}
			if e := owner.promoteWait(op, 10, heads[queue], uint64(7+queue)); e != nil {
				return nil, e
			}
			if e := owner.promoteWait(op, 10, heads[queue], uint64(7+queue)); e != nil {
				return nil, e // duplicate head promotion is a no-op
			}
		}
		return nil, nil
	})
	require.NoError(t, err)
	_, err = f.store.Commit() // ready queue and all waiting effects survive a block boundary
	require.NoError(t, err)
	boundary, err = NewRollbackContainment(f.store)
	require.NoError(t, err)
	owner.boundary = boundary
	refused := errors.New("synthetic evaluator refusal")
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, e := owner.evaluatePromoted(op, 10, func([]byte) error { return refused })
		return nil, e
	})
	require.ErrorIs(t, err, refused)
	for _, tc := range []struct {
		name    string
		failure error
		class   vm.DRWAErrorClass
	}{
		{name: "pending_retry", failure: vm.DRWAWorkPending(errors.New("synthetic missing work")), class: vm.DRWAPending},
		{name: "local_stop", failure: vm.DRWALocalRecordFault("synthetic store"), class: vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				_, e := owner.evaluatePromoted(op, 10, func([]byte) error { return tc.failure })
				return nil, e
			})
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
		})
	}
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, e := owner.evaluatePromoted(op, 10, func([]byte) error { return nil })
		return nil, e
	})
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "a no-op evaluator must not strand a popped effect")
	var seen [][]byte
	var booked uint64
	observer := &testOnlyRecipientOutcomeObserver{}
	for blockIndex := 0; blockIndex < 2; blockIndex++ {
		err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			count, e := owner.evaluatePromoted(op, 10, func(effect []byte) error {
				seen = append(seen, bytes.Clone(effect))
				e := owner.consumeEvaluation(op, 10, effect, 4, func(_ *rollbackOperation, price, units uint64) error {
					require.Equal(t, uint64(1), price)
					booked += units // synthetic observer; no fee value or production booker
					return nil
				})
				if e != nil {
					return e
				}
				account, e := owner.codec.state.systemAccount()
				if e != nil {
					return e
				}
				pending, e := owner.readEffect(account, effect)
				if e != nil {
					return e
				}
				terminal := *pending
				terminal.phase = recipientEffectApplied
				terminal.outcomeHash = f.records.codec.hasher.Compute("TEST-ONLY outcome " + string(effect))
				if e = owner.write(op, 10, terminal); e != nil {
					return e
				}
				observer.observe(pending.phase, terminal.phase)
				return nil
			})
			if e != nil {
				return nil, e
			}
			if blockIndex == 0 {
				require.Equal(t, syntheticRecipientBlockStartW, count)
			} else {
				require.Equal(t, 2, count)
			}
			return nil, nil
		})
		require.NoError(t, err)
		_, err = f.store.Commit()
		require.NoError(t, err)
	}
	require.Equal(t, expected, seen)
	require.Equal(t, uint64(24), booked)
	require.Equal(t, 6, observer.applied)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	first, err := owner.readEffect(account, expected[0])
	require.NoError(t, err)
	require.Equal(t, uint64(96), first.retainedUnits)
	root, err := recipientReadyRootRead(account, f.records.codec.hasher.Size())
	require.NoError(t, err)
	require.False(t, root.present)
	qualRecordPut(t, f.store, recipientReadyRootKey, []byte{2})
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	_, err = recipientReadyRootRead(account, f.records.codec.hasher.Size())
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "malformed committed ready state is deterministic")
	var closed recipientPendingRecords
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(closed.promoteWait(nil, 10, heads[0], 7)), "OQ4 defaults off")
}

func TestY08RecipientWaitsForBothExactDependencyVersions(t *testing.T) {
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
	effect := f.records.codec.hasher.Compute("two-dependency-effect")
	deps := []recipientDependency{
		{head: f.records.codec.hasher.Compute("CEB-head"), version: 7},
		{head: f.records.codec.hasher.Compute("price-head"), version: 11},
	}
	sort.Slice(deps, func(i, j int) bool { return bytes.Compare(deps[i].head, deps[j].head) < 0 })
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		r := recipientPendingRecord{effect: effect, envelopeHash: f.records.codec.hasher.Compute("envelope"),
			originalHash: f.records.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
			destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
			gasPrice: 1, retainedUnits: 100, dependencies: deps, reason: "CEB+PRICE", phase: recipientEffectPending}
		if e := owner.write(op, 10, r); e != nil {
			return nil, e
		}
		for _, dep := range deps {
			if e := owner.appendWait(op, 10, effect, dep.head, dep.version); e != nil {
				return nil, e
			}
		}
		return nil, owner.promoteWait(op, 10, deps[0].head, deps[0].version)
	})
	require.NoError(t, err)
	var booked uint64
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		count, e := owner.evaluatePromoted(op, 10, func(id []byte) error {
			require.Equal(t, effect, id)
			return owner.consumeEvaluation(op, 10, id, 4, func(_ *rollbackOperation, _, units uint64) error { booked += units; return nil })
		})
		require.Equal(t, 1, count)
		return nil, e
	})
	require.NoError(t, err)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	pending, err := owner.readEffect(account, effect)
	require.NoError(t, err)
	require.Equal(t, recipientEffectPending, pending.phase)
	require.True(t, pending.dependencies[0].resolved)
	require.False(t, pending.dependencies[1].resolved)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, owner.promoteWait(op, 10, deps[1].head, deps[1].version)
	})
	require.NoError(t, err)
	observer := &testOnlyRecipientOutcomeObserver{}
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		count, e := owner.evaluatePromoted(op, 10, func(id []byte) error {
			if e := owner.consumeEvaluation(op, 10, id, 4, func(_ *rollbackOperation, _, units uint64) error { booked += units; return nil }); e != nil {
				return e
			}
			account, e := owner.codec.state.systemAccount()
			if e != nil {
				return e
			}
			before, e := owner.readEffect(account, id)
			if e != nil {
				return e
			}
			after := *before
			after.phase, after.outcomeHash = recipientEffectApplied, f.records.codec.hasher.Compute("TEST-ONLY terminal")
			if e = owner.write(op, 10, after); e != nil {
				return e
			}
			observer.observe(before.phase, after.phase)
			return nil
		})
		require.Equal(t, 1, count)
		return nil, e
	})
	require.NoError(t, err)
	require.Equal(t, uint64(8), booked)
	require.Equal(t, 1, observer.applied)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	terminal, err := owner.readEffect(account, effect)
	require.NoError(t, err)
	require.Equal(t, recipientEffectApplied, terminal.phase)
	require.True(t, terminal.dependencies[0].resolved && terminal.dependencies[1].resolved)
}
