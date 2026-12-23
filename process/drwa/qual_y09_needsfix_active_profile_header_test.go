package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The active-profile reader uses the same evaluated native header both before
// and after its independent source read. A local source failure at either
// read must keep its class and cause through the public parameter lookup.
func TestY09NeedsfixActiveProfileHeaderFaultClass(t *testing.T) {
	for _, tc := range []struct {
		name      string
		afterRead bool
		pending   bool
	}{
		{name: "local_before"},
		{name: "local_after", afterRead: true},
		{name: "pending_before", pending: true},
		{name: "pending_after", afterRead: true, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp228WorldNew(t, 4, 2, 2)
			_, evidence, p, reader := qualClaudeR50Reader(t, w)
			value, err := p.MinTimelockForActionClass("TEST")
			require.NoError(t, err, "accepted control")
			require.Equal(t, HeaderMilliseconds(5), value)
			root, err := w.store.RootHash()
			require.NoError(t, err)
			journal := w.store.JournalLen()

			cause := errors.New("evaluated native header source unavailable")
			fault := vm.DRWALocalRecordFault("evaluated header", cause)
			wantClass := vm.DRWANodeLocal
			if tc.pending {
				fault = vm.DRWAWorkPending(cause)
				wantClass = vm.DRWAPending
			}
			sequence := &qualClaudeR50SequenceTime{HeaderTimeSource: reader.time, errs: []error{fault}}
			if tc.afterRead {
				sequence.errs = []error{nil, fault}
			}
			reader.time = sequence
			evidence.observed = nil
			value, err = p.MinTimelockForActionClass("TEST")
			require.Zero(t, value)
			require.ErrorIs(t, err, cause)
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			if tc.pending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
			if tc.afterRead {
				require.Same(t, w.ctx, evidence.observed)
				require.Equal(t, 2, sequence.calls)
			} else {
				require.Nil(t, evidence.observed)
				require.Equal(t, 1, sequence.calls)
			}
			after, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
}

// ExecutionCoordinates acquires the native header lease. Its owner callback
// can fail because this node cannot serve the operation, independently of
// the immutable coordinates captured from the header.
func TestY09NeedsfixActiveProfileCoordinateFaultClass(t *testing.T) {
	for _, tc := range []struct {
		name      string
		afterRead bool
		pending   bool
	}{
		{name: "local_before"},
		{name: "local_after", afterRead: true},
		{name: "pending_before", pending: true},
		{name: "pending_after", afterRead: true, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp228WorldNew(t, 4, 2, 2)
			f, evidence := qualR50NativeProfileParams(t, w, []byte(qualClaudeR50Profile))
			cause := errors.New("native header lease unavailable")
			fault := vm.DRWALocalRecordFault("header lease", cause)
			wantClass := vm.DRWANodeLocal
			if tc.pending {
				fault = vm.DRWAWorkPending(cause)
				wantClass = vm.DRWAPending
			}
			inject := false
			leaseCalls := 0
			ctx, err := w.clock.BeginBound(&block.MetaBlockV3{Epoch: 10, TimestampMs: 100},
				func() (func(), error) { return func() {}, nil },
				func() error {
					if !inject {
						return nil
					}
					leaseCalls++
					if !tc.afterRead && leaseCalls == 1 || tc.afterRead && leaseCalls == 2 {
						return fault
					}
					return nil
				})
			require.NoError(t, err)
			p, err := f.NativeActiveProfileParamsAt(ctx)
			require.NoError(t, err)
			value, err := p.MinTimelockForActionClass("TEST")
			require.NoError(t, err, "accepted control")
			require.Equal(t, HeaderMilliseconds(5), value)
			root, err := w.store.RootHash()
			require.NoError(t, err)
			journal := w.store.JournalLen()

			inject = true
			leaseCalls = 0
			evidence.observed = nil
			value, err = p.MinTimelockForActionClass("TEST")
			require.Zero(t, value)
			require.ErrorIs(t, err, cause)
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			if tc.pending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
			if tc.afterRead {
				require.Same(t, ctx, evidence.observed)
				require.Equal(t, 2, leaseCalls)
			} else {
				require.Nil(t, evidence.observed)
				require.Equal(t, 1, leaseCalls)
			}
			after, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, w.store.JournalLen())
		})
	}
}
