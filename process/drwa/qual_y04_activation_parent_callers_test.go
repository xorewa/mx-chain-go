package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The completed bootstrap's selected Active parent is a retained state read.
// A codec fault there cannot become a public setup-content refusal.
func TestY04CompletedActivationBootstrapKeepsParentCodecFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"local", func(e error) error { return vm.DRWALocalRecordFault("completed activation parent", e) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := sp238JoinedNew(t, false)
			code, err := j.e.r.run()
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, code)
			store := j.e.r.w.store
			_, err = store.Commit()
			require.NoError(t, err)
			host := j.e.args.Host.(*BurnBoundConvergenceHost).ConvergenceHost
			boundary, err := NewRollbackContainment(store)
			require.NoError(t, err)
			r, err := newConvergenceRecords(store, boundary, j.phase.codec.marshaller, j.phase.codec.hasher, 4096, 3, host)
			require.NoError(t, err)
			tr, err := j.phase.transition(j.e.token)
			require.NoError(t, err)
			_, err = completedActivationBootstrap(r, tr)
			require.NoError(t, err, "the installed Active parent is accepted")
			raw := j.e.value(append([]byte(registrationActivationPrefix), j.e.token...))
			require.NotEmpty(t, raw)
			root, journal := qualSP224State(t, store)
			native := r.codec.marshaller
			defer func() { r.codec.marshaller = native }()
			cause := errors.New("completed activation parent decoder unavailable")
			reached := 0
			r.codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			_, err = completedActivationBootstrap(r, tr)
			require.Equal(t, 1, reached, "the selected completed parent decoder was reached")
			require.ErrorIs(t, err, errSetupControlCompletion)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
