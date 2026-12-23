package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST-ONLY outcome observer. It sees a durable phase transition in the
// fixture; it does not construct a receipt/refund carrier or select gas.
type testOnlyRecipientOutcomeObserver struct{ applied, returned int }

func (o *testOnlyRecipientOutcomeObserver) observe(before, after recipientEffectPhase) {
	if before != recipientEffectPending {
		return
	}
	if after == recipientEffectApplied {
		o.applied++
	}
	if after == recipientEffectReturned {
		o.returned++
	}
}

func TestY08RecipientQueueInternalFailuresStopLocally(t *testing.T) {
	_, err := recipientWaitKey(nil, nil, 1)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	f := qualScopedNew(t)
	head := f.records.codec.hasher.Compute("exact-head")
	key7, err := recipientWaitKey(f.records.codec, head, 7)
	require.NoError(t, err)
	key8, err := recipientWaitKey(f.records.codec, head, 8)
	require.NoError(t, err)
	require.NotEqual(t, key7, key8, "a later version cannot wake an earlier queue")
	_, err = recipientWaitKey(f.records.codec, []byte("short"), 1)
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	var absent *recipientPendingRecords
	_, err = absent.readEffect(nil, nil)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	owner := &recipientPendingRecords{codec: f.records.codec}
	_, err = owner.readEffect(nil, []byte("short"))
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(owner.saveEffect(nil, 1, nil)))
}

func TestY08RecipientWaitQueueFIFOAndSyntheticW(t *testing.T) {
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // explicitly synthetic, never factory-wired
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
	owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records, EnableOQ4DestinationExemptBudget: true}
	head := f.records.codec.hasher.Compute("classification-head")
	var seen [][]byte
	observer := &testOnlyRecipientOutcomeObserver{}
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		for i := 0; i < syntheticRecipientBlockStartW+1; i++ {
			effect := f.records.codec.hasher.Compute(string([]byte{byte(i + 1)}))
			// Synthetic fixture gas only; no production price is selected.
			r := recipientPendingRecord{effect: effect, envelopeHash: f.records.codec.hasher.Compute("envelope"),
				originalHash: f.records.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32), destination: bytes.Repeat([]byte{2}, 32),
				origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1}, gasPrice: 1, retainedUnits: 100,
				dependencies: []recipientDependency{{head: head, version: 7}}, reason: "CLASSIFICATION", phase: recipientEffectPending}
			if e := owner.write(op, 10, r); e != nil {
				return nil, e
			}
			if e := owner.appendWait(op, 10, effect, head, 7); e != nil {
				return nil, e
			}
		}
		count, e := owner.evaluateReadyQueue(op, 10, head, 7, func(effect []byte) error { seen = append(seen, bytes.Clone(effect)); return nil })
		if e != nil {
			return nil, e
		}
		require.Equal(t, syntheticRecipientBlockStartW, count)
		next, e := owner.popWait(op, 10, head, 7)
		if e != nil {
			return nil, e
		}
		require.NotEmpty(t, next)
		empty, e := owner.popWait(op, 10, head, 7)
		if e != nil {
			return nil, e
		}
		require.Empty(t, empty)
		account, e := owner.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		pending, e := owner.readEffect(account, seen[0])
		if e != nil {
			return nil, e
		}
		terminal := *pending
		terminal.phase = recipientEffectApplied
		terminal.outcomeHash = f.records.codec.hasher.Compute("test-only outcome identity")
		terminal.retainedUnits = 0
		if e = owner.write(op, 10, terminal); e != nil {
			return nil, e
		}
		observer.observe(pending.phase, terminal.phase)
		if e = owner.write(op, 10, terminal); e != nil {
			return nil, e
		} // exact duplicate is a no-op
		stored, e := owner.readEffect(account, seen[0])
		if e != nil {
			return nil, e
		}
		require.Equal(t, recipientEffectApplied, stored.phase)
		require.Equal(t, terminal.outcomeHash, stored.outcomeHash)
		return nil, nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, observer.applied)
	require.Zero(t, observer.returned)
	require.Len(t, seen, syntheticRecipientBlockStartW)
	for i, effect := range seen {
		require.Equal(t, f.records.codec.hasher.Compute(string([]byte{byte(i + 1)})), effect)
	}
}
