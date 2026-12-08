package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test-only local completion observer. It can acknowledge ordinary local
// bookkeeping, but does not own or supply remote source authority, funding,
// effect identity, or any canonical result.
type r50LocalBatchObserver struct {
	orderedBatchSourceHost
	finished []orderedBatch
	outputs  []*vmcommon.VMOutput
	err      error
}

func (h *r50LocalBatchObserver) IsInterfaceNil() bool { return h == nil }
func (h *r50LocalBatchObserver) FinishSourceBatch(b orderedBatch, output *vmcommon.VMOutput) error {
	h.finished = append(h.finished, b.detached())
	h.outputs = append(h.outputs, output)
	return h.err
}

// Test-only remote service is available as an interface, but has no
// reservation or authorization. Its work must never start.
type r50UnavailableBatchCarrier struct {
	*r50LocalBatchObserver
	t *testing.T
}

func (h *r50UnavailableBatchCarrier) PrepareNativeBatchEffect(orderedBatch, *nativeValidation.NativeOriginalSourceAuthorization) (valueEffectIdentity, error) {
	h.t.Fatal("no remote reservation may begin without source accounting")
	return valueEffectIdentity{}, errOrderedBatch
}
func (h *r50UnavailableBatchCarrier) FinishNativeBatchEffect(orderedBatch, valueEffectIdentity, CarrierReservation, *vmcommon.VMOutput) error {
	h.t.Fatal("no remote completion may begin without a reservation")
	return errOrderedBatch
}
func (h *r50UnavailableBatchCarrier) ReadNativeBatchEffect(orderedBatch, *nativeValidation.NativeOriginalSourceAuthorization, valueEffectIdentity) (valueEffectIdentity, error) {
	h.t.Fatal("no remote effect may be read without a source reservation")
	return valueEffectIdentity{}, errOrderedBatch
}

func TestQualR50BatchCompletionLocalObserverAndUnavailableRemote(t *testing.T) {
	store := qualContainmentStore(t)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	root, err := store.RootHash()
	require.NoError(t, err)
	from, to := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	batch := orderedBatch{source: from, destination: to, legs: []orderedBatchLeg{{identifier: []byte("ORD-abcdef"), quantity: big.NewInt(2)}}}
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
	observer := &r50LocalBatchObserver{}
	carrier := &r50UnavailableBatchCarrier{r50LocalBatchObserver: observer, t: t}
	bound := &boundNativeBatchSource{orderedBatchSourceHost: carrier}
	require.NoError(t, bound.FinishSourceBatch(batch, out))
	require.Len(t, observer.finished, 1)
	require.Equal(t, batch, observer.finished[0])
	require.Same(t, out, observer.outputs[0])
	unavailable := errors.New("local result service unavailable")
	observer.err = unavailable
	require.ErrorIs(t, bound.FinishSourceBatch(batch, out), unavailable)
	require.Len(t, observer.finished, 2)

	// The same interface is not sufficient for cross-shard work. A missing
	// accounting owner refuses both phases without invoking the carrier.
	bound.remote = true
	require.ErrorIs(t, bound.ReserveSourceBatch(batch), errOrderedBatch)
	require.ErrorIs(t, bound.FinishSourceBatch(batch, out), errOrderedBatch)
	require.Len(t, observer.finished, 2)
	require.Nil(t, bound.identity)
	require.Nil(t, bound.reservation)
	require.Equal(t, uint64(20), out.GasRemaining)
	require.Empty(t, out.OutputAccounts)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}
