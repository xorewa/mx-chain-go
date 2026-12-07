package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	stateMocks "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Only detached in-memory observation data is supplied. This is not a
// canonical-proof fixture, receipt writer, or native transaction test.
func TestQualR17R50ReceiptSnapshotOwnsEveryReturnedValue(t *testing.T) {
	wide := new(big.Int).Lsh(big.NewInt(1), 80)
	fee := new(big.Int).Add(wide, big.NewInt(17))
	refund := new(big.Int).Set(wide)
	record := NativeLifecycleReceipt{
		OriginalHash: []byte("ordinary observation fixture"),
		Payer:        []byte("test payer"), RefundBeneficiary: []byte("test beneficiary"),
		RefundSCRHash: []byte("test result label"), ChargedGas: 31, RefundGas: 7,
		FeeAtomic: fee, RefundAtomic: refund, NativeCompleted: true,
		Coordinates: SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 3, Round: 4},
	}
	o := &CanonicalLifecycleReceipt{record: &record, origin: []byte("test origin label"),
		asOf: SourceReceiptCoordinates{Shard: 2, Epoch: 5, Nonce: 6, Round: 7}}
	first, origin, at := o.Snapshot()
	require.Equal(t, record, first)
	require.Equal(t, []byte("test origin label"), origin)
	require.Equal(t, o.asOf, at)
	// A consumer may edit its copy without changing a subsequent observation.
	for _, b := range [][]byte{first.OriginalHash, first.Payer, first.RefundBeneficiary, first.RefundSCRHash, origin} {
		b[0] = 0
	}
	first.FeeAtomic.SetInt64(0)
	first.RefundAtomic.SetInt64(0)
	first.Coordinates.Nonce = 0
	second, origin2, at2 := o.Snapshot()
	require.Equal(t, record, second)
	require.Equal(t, []byte("ordinary observation fixture"), second.OriginalHash)
	require.Equal(t, []byte("test payer"), second.Payer)
	require.Equal(t, []byte("test beneficiary"), second.RefundBeneficiary)
	require.Equal(t, []byte("test result label"), second.RefundSCRHash)
	require.Equal(t, SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 3, Round: 4}, second.Coordinates)
	require.Equal(t, new(big.Int).Add(wide, big.NewInt(17)), second.FeeAtomic)
	require.Equal(t, wide, second.RefundAtomic)
	require.Equal(t, []byte("test origin label"), origin2)
	require.Equal(t, at, at2)

	var absent *CanonicalLifecycleReceipt
	for _, v := range []*CanonicalLifecycleReceipt{absent, {}} {
		got, label, coordinates := v.Snapshot()
		require.Equal(t, NativeLifecycleReceipt{}, got)
		require.Nil(t, label)
		require.Equal(t, SourceReceiptCoordinates{}, coordinates)
	}
}

// Ordinary integer arithmetic only. Cross-check the exact representable
// boundary and independently inspect input/output ownership on both paths.
func TestQualR17R50ExposureWidthAndConservation(t *testing.T) {
	// Test-scoped width: a two-byte nonnegative unsigned amount.
	for _, width := range []int{1, 2, 4, 8} {
		max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(width*8)), big.NewInt(1))
		// Boundaries in an illustrative detached book: the held and required
		// quantities are exactly representable; one unit of outgoing work
		// leaves an independently computed one-unit shortfall.
		settled := new(big.Int).Set(max)
		unfulfilled := new(big.Int).Sub(max, big.NewInt(1))
		fulfilled := big.NewInt(1)
		pending := big.NewInt(1)
		got, err := measureOpenRedemptionExposure(settled, unfulfilled, fulfilled, pending, width)
		require.NoError(t, err)
		require.Equal(t, max, got.controlledRequired)
		require.Equal(t, new(big.Int).Sub(max, big.NewInt(1)), got.settledAvailable)
		require.Equal(t, big.NewInt(1), got.shortfall)
		got.controlledRequired.SetInt64(0)
		got.settledAvailable.SetInt64(0)
		got.shortfall.SetInt64(0)
		require.Equal(t, max, settled)
		require.Equal(t, new(big.Int).Sub(max, big.NewInt(1)), unfulfilled)
		require.Equal(t, big.NewInt(1), fulfilled)
		require.Equal(t, big.NewInt(1), pending)

		// Each component still fits, but their aggregate does not.
		out, err := measureOpenRedemptionExposure(settled, max, fulfilled, pending, width)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, openRedemptionExposure{}, out)
	}
	// A pending book amount cannot exceed its settled amount; an unavailable
	// component must not be silently interpreted as zero.
	for _, values := range [][4]*big.Int{
		{big.NewInt(1), big.NewInt(0), big.NewInt(0), big.NewInt(2)},
		{big.NewInt(1), nil, big.NewInt(0), big.NewInt(0)},
	} {
		out, err := measureOpenRedemptionExposure(values[0], values[1], values[2], values[3], 1)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, openRedemptionExposure{}, out)
	}
}

// Snapshot ordinary account-store observations, without executing a batch
// or changing any account. Multiple stores must remain separately indexed.
func TestQualR17R50OrdinaryBatchSnapshotDetached(t *testing.T) {
	roots := [][]byte{[]byte("first store"), []byte("second store"), []byte("third store")}
	counts := []int{0, 3, 11}
	expectedRoots := [][]byte{[]byte("first store"), []byte("second store"), []byte("third store")}
	expectedCounts := []int{0, 3, 11}
	stores := make([]state.AccountsAdapter, len(roots))
	for i := range roots {
		stores[i] = &stateMocks.AccountsStub{
			RootHashCalled:   func() ([]byte, error) { return roots[i], nil },
			JournalLenCalled: func() int { return counts[i] },
		}
	}
	got, err := snapshotBatchAttempt(stores)
	require.NoError(t, err)
	require.Equal(t, expectedRoots, got.roots)
	require.Equal(t, expectedCounts, got.journals)
	for i := range roots {
		roots[i][0] = 0
		counts[i]++
	}
	require.Equal(t, expectedRoots, got.roots)
	require.Equal(t, expectedCounts, got.journals)
	// An unavailable ordinary store must not return a partial observation.
	unavailable := errors.New("test store unavailable")
	stores[1] = &stateMocks.AccountsStub{
		RootHashCalled: func() ([]byte, error) { return nil, unavailable },
	}
	partial, err := snapshotBatchAttempt(stores)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, batchSavepoint{}, partial)
}
