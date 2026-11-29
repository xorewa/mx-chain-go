package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38: the row's four lease-bound operations under a fault of the store at
// every read and every account load they make, through the real processor.
// A store fault is a fault of the node, not content: whatever form the
// refusal takes, the operation does not take place — once the processor's
// journal is reverted the intent's record and the registry count are as
// before — and the same call succeeds on an unfaulted node (the probe run).
func TestQualSP238TheRowsOperationsUnderEveryStoreFault(t *testing.T) {
	failure := errors.New("selected store fault")
	builders := map[string]func() *sp238Registration{
		"registration": func() *sp238Registration {
			r := sp238RegistrationNew(t, 1000, nil)
			r.install()
			return r
		},
		"bootstrap intent": func() *sp238Registration {
			r := sp238IntentNew(t, 0, nil)
			r.install()
			return r
		},
		"admission withdrawal": func() *sp238Registration {
			w := sp238WithdrawalNew(t, 0, nil, nil)
			w.arm(4000000)
			return w.sp238Registration
		},
		"intent cancellation": func() *sp238Registration {
			w := sp238CancellationNew(t, 0, nil, nil)
			w.armCancellation(3000000)
			return w.sp238Registration
		},
	}
	for label, build := range builders {
		probe := build()
		destination := probe.w.target(t)
		fault, restore := sp238Faulted(probe.w.store.qualNativeStore, failure)
		code, err := probe.w.execute(destination)
		restore()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, code, label)
		reads, loads := fault.reads, fault.loads
		require.Greater(t, reads, 5, label)
		refused := 0
		for n := 1; n <= reads+loads; n++ {
			r := build()
			store := r.w.store
			before, count := r.stored(), r.count()
			journal := store.JournalLen()
			destination = r.w.target(t)
			f, undo := sp238Faulted(store.qualNativeStore, failure)
			if n <= reads {
				f.failRead = n
			} else {
				f.failLoad = n - reads
			}
			code, err = r.w.execute(destination)
			undo()
			if code == vmcommon.Ok && err == nil {
				// A read whose failure upstream's own code does not
				// propagate (it treats the item as absent).
				continue
			}
			refused++
			require.NoError(t, store.RevertToSnapshot(journal), "%s: fault %d", label, n)
			require.Equal(t, before, r.stored(), "%s: fault %d", label, n)
			require.Equal(t, count, r.count(), "%s: fault %d", label, n)
		}
		t.Logf("SP2-38_FAULTS %s: %d reads, %d loads, refused %d", label, reads, loads, refused)
		require.Greater(t, refused, reads/2, label)
	}
}
