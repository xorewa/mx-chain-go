package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// K.13 inventory case K13 ("interrupted activation / partial-state
// boundary") for the store's WRITES: the read and load faults have their own
// sweep (TestQualSP238ActivationUnderEveryStoreFault); this one fails, in
// turn, each key write and each account save that an activation through the
// real processor makes, on accounts the store handed out.
//
// For every position the result is all or nothing:
//   - the processor returned an error (the hard class: the block's own
//     revert is the caller's): after the journal is reverted to where the
//     transaction began, the token is BootstrapDeny, there is no genesis
//     body, no current pointer, no lifecycle record, and the phase is PENDING;
//   - the processor returned no error and a failed call: it reverted the
//     call itself, and the same five things hold WITHOUT any revert by the
//     test;
//   - the processor returned no error and Ok (the failed write was not one
//     the activation depends on): the whole group is there.
//
// The count of each outcome is logged; at least one position must have
// refused, or the sweep would have shown nothing.
func TestQualSP238ActivationUnderEveryWriteAndSaveFault(t *testing.T) {
	failure := errors.New("selected store fault")
	probe := sp238EntryNew(t, &sp238Entry{})
	destination := probe.r.w.target(t)
	fault, _ := sp238Faulted(probe.r.w.store.qualNativeStore, failure)
	code, err := probe.r.w.execute(destination)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	writes, saves := fault.writes, fault.saves
	t.Logf("SP2-38_WRITE_FAULTS an activation through the processor: %d key writes, %d account saves", writes, saves)
	require.Greater(t, writes, 4, "at least the activation's own records")
	require.Greater(t, saves, 0)

	hard, failed, complete := 0, 0, 0
	for n := 1; n <= writes+saves; n++ {
		e := sp238EntryNew(t, &sp238Entry{})
		store := e.r.w.store
		_, journal := qualSP224State(t, store)
		destination := e.r.w.target(t)
		f, restore := sp238Faulted(store.qualNativeStore, failure)
		if n <= writes {
			f.failWrite = n
		} else {
			f.failSave = n - writes
		}
		code, err := e.r.w.execute(destination)
		restore()

		epoch := qualA38U64(1)
		activation := e.value(append([]byte(registrationActivationPrefix), e.token...))
		if err == nil && code == vmcommon.Ok {
			complete++
			require.Equal(t, "Active", string(qualA38Split(activation)[2]), "position %d", n)
			require.Equal(t, e.ceb.raw, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...)), "position %d", n)
			require.Equal(t, qualRecordFrame(epoch, e.ceb.hash), e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)), "position %d", n)
			require.Equal(t, qualRecordFrame(e.token, epoch, []byte("SETUP")), e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), "position %d", n)
			require.Equal(t, "COMPLETE", string(qualA38Split(e.value(e.phaseKey))[1]), "position %d", n)
			continue
		}
		if err != nil {
			hard++
			require.NoError(t, store.RevertToSnapshot(journal), "position %d", n)
		} else {
			failed++
		}
		require.Equal(t, qualRecordFrame(e.token, e.r.ctx.intentID, []byte("BootstrapDeny")),
			e.value(append([]byte(registrationActivationPrefix), e.token...)), "position %d (error %v, code %v)", n, err, code)
		require.Empty(t, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, epoch)...)), "position %d: no genesis body", n)
		require.Empty(t, e.value(append([]byte(currentLocalPointerPrefix), qualRecordFrame(e.token)...)), "position %d: no current pointer", n)
		require.Empty(t, e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)), "position %d: no lifecycle record", n)
		require.Equal(t, "PENDING", string(qualA38Split(e.value(e.phaseKey))[1]), "position %d: the phase is not completed", n)
	}
	t.Logf("SP2-38_WRITE_FAULTS of %d positions: %d ended in a processor error, %d in a failed call, %d completed whole", writes+saves, hard, failed, complete)
	require.Greater(t, hard+failed, 0)
}
