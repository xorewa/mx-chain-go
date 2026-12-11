package drwa

import (
	"bytes"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// PB02-B remains unadmitted. Independent issuer instances, including a
// reconstructed instance, cannot turn an operation into an approval.
func TestQualR24SP248PB02HeldIssuerRefusals(t *testing.T) {
	var owner redemptionControlOwner = heldRedemptionControlOwner{}
	require.False(t, owner.IsInterfaceNil())
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	subject := sp248ControlSubject(w, []byte("synthetic-sp2-03-programme-1"))
	digest := codec.hasher.Compute("synthetic PB02 held request")
	root, journal := qualSP224State(t, w.db)
	root = bytes.Clone(root)
	actions := []redemptionControlAction{
		redemptionApproveHolderOutbound, redemptionApproveAdminOutbound,
		redemptionStartDrain, redemptionStartHold, redemptionCollect,
		redemptionPay, redemptionBurn, redemptionRelease, 0,
	}
	var approvals atomic.Int64
	for restart := 0; restart < 2; restart++ {
		var wg sync.WaitGroup
		errs := make(chan error, len(actions)*3)
		for _, action := range actions {
			for _, issuer := range []redemptionControlOwner{heldRedemptionControlOwner{}, heldRedemptionControlOwner{}, nil} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					req := redemptionControlRequest{
						action: action, quantity: big.NewInt(1),
						digest: digest,
					}
					errs <- withOpenRedemptionApproval(codec, issuer,
						subject, 1, req, 8,
						func(redemptionControlRequest) error { approvals.Add(1); return nil })
				}()
			}
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.ErrorIs(t, err, errSupplyAccounting)
			require.True(t, err == errSupplyAccounting)
		}
		require.Zero(t, approvals.Load())
		after, afterJournal := qualSP224State(t, w.db)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	require.Zero(t, approvals.Load())
	err := owner.WithOriginControl(redemptionControlSubject{}, redemptionControlRequest{},
		func(redemptionControlObservation) error { approvals.Add(1); return nil })
	require.ErrorIs(t, err, errSupplyAccounting)
	require.True(t, err == errSupplyAccounting)
	require.Zero(t, approvals.Load())
	after, afterJournal := qualSP224State(t, w.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// A real retained origin state cannot substitute for an independent current
// policy owner. Refusal leaves the canonical root and journal unchanged.
func TestQualR24SP248HeldSupplyProgramme(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	var view lifecycleReadView
	require.NoError(t, w.owner.Execute(func() (*vmcommon.VMOutput, error) {
		return w.reader.current.withCurrent(w.setup.context, w.token, 1, w.setup.hash,
			func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
				view = cloneLifecycleReadView(v)
				return nil, nil
			})
	}))
	root, journal := qualSP224State(t, w.db)
	root = bytes.Clone(root)
	unchanged := func() {
		t.Helper()
		after, afterJournal := qualSP224State(t, w.db)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	digest := w.reader.current.current.codec.hasher.Compute("synthetic held programme read")
	var held supplyProgrammePolicyOwner = heldSupplyProgrammePolicyOwner{}
	require.False(t, held.IsInterfaceNil())
	obs, err := held.VerifySupplyProgramme(w.setup.context, view, digest, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.True(t, err == errSupplyAccounting)
	require.Equal(t, supplyProgrammeObservation{}, obs)
	unchanged()

	// A malformed action digest is refused before consulting any policy or
	// origin state, including when a policy object has been attached.
	malformed := &nativeSupplyProgrammeReader{reader: w.reader, policy: held}
	obs, err = malformed.ReadSupplyProgramme(w.setup.context, view, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.True(t, err == errSupplyAccounting)
	require.Equal(t, supplyProgrammeObservation{}, obs)
	unchanged()

	for _, policy := range []supplyProgrammePolicyOwner{nil, held} {
		reader := &nativeSupplyProgrammeReader{reader: w.reader, policy: policy}
		err = w.owner.Execute(func() (*vmcommon.VMOutput, error) {
			got, readErr := reader.ReadSupplyProgramme(w.setup.context, view, digest)
			require.Equal(t, supplyProgrammeObservation{}, got)
			return nil, readErr
		})
		require.ErrorIs(t, err, errSupplyAccounting)
		require.True(t, err == errSupplyAccounting)
		unchanged()
	}
	after, afterJournal := qualSP224State(t, w.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
