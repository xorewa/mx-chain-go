package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The class-bound projection expiry is checked before the arm's final time
// comparison. A native lease fault at that final read must keep its source
// class; it cannot become a deterministic administrative-transfer denial.
func TestY09NeedsfixAdministrativeTransferArmKeepsLeaseCause(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
	}{
		{name: "local"},
		{name: "pending", pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock, _ := qualHeaderTimeOwnerAndFlags(t)
			cause := errors.New("arm coordinate lease unavailable")
			fault := vm.DRWALocalRecordFault("arm coordinate", cause)
			wantClass := vm.DRWANodeLocal
			if tc.pending {
				fault = vm.DRWAWorkPending(cause)
				wantClass = vm.DRWAPending
			}
			inject := false
			leases := 0
			ctx, err := clock.BeginBound(&block.MetaBlockV3{Epoch: 10, TimestampMs: 106},
				func() (func(), error) { return func() {}, nil },
				func() error {
					if inject {
						leases++
						if leases == 3 {
							return fault
						}
					}
					return nil
				})
			require.NoError(t, err)
			record := &governedActionRecord{window: governedActionWindow{proposedAt: 100, earliest: 105, validUntil: 120}}
			host := &sp253ArmHost{qualGovernedActionHost: &qualGovernedActionHost{},
				bounds: projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}}
			selected, expiry, err := administrativeTransferArm(record, host, ctx, true, 7)
			require.NoError(t, err, "accepted coordinate and class-bound control")
			require.Same(t, host, selected)
			require.Equal(t, HeaderMilliseconds(113), expiry)
			require.Zero(t, host.emits)

			inject, leases = true, 0
			selected, expiry, err = administrativeTransferArm(record, host, ctx, true, 7)
			require.Nil(t, selected)
			require.Zero(t, expiry)
			require.Equal(t, 3, leases, "the final arm coordinate read failed")
			require.ErrorIs(t, err, cause)
			require.Equal(t, wantClass, vm.ClassOfDRWAError(err))
			if tc.pending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
			}
			require.Zero(t, host.emits)
		})
	}
}
