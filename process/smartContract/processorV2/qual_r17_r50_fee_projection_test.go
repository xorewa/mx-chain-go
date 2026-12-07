package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached fee calculation only, using the existing labelled pricing double.
// No VM, protected operation, supplied refund SCR, authority, or transaction
// admission is performed. Expected fee arithmetic is independent of the
// implementation: move=30, base=10, unit processing charge=2 in the fixture.
func TestQualR17R50DetachedLocalFeeProjection(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	local, remote := make([]byte, 32), make([]byte, 32)
	local[0], remote[0], remote[31] = 1, 1, 1
	require.True(t, sc.isSelfShard(local))
	require.False(t, sc.isSelfShard(remote))

	for _, gasLimit := range []uint64{10, 11, 21, 100, 257} {
		for _, gasRemaining := range []uint64{0, gasLimit - 10} {
			used := gasLimit - gasRemaining
			expectedFee := new(big.Int).SetUint64(30 + 2*(used-10))
			expectedRefund := new(big.Int).SetUint64(2 * gasRemaining)
			tx := &transaction.Transaction{SndAddr: local, RcvAddr: remote, GasLimit: gasLimit}
			for _, completed := range []bool{false, true} {
				a, err := sc.drwaNativeSuccessAccounting(tx, []byte("ordinary calculation label"),
					&vmcommon.VMOutput{GasRemaining: gasRemaining}, nil, expectedFee, completed)
				require.NoError(t, err)
				require.Equal(t, used, a.ChargedGas)
				require.Equal(t, gasRemaining, a.RefundGas)
				require.Equal(t, expectedFee, a.FeeAtomic)
				require.Equal(t, expectedRefund, a.RefundAtomic)
				require.Equal(t, completed, a.NativeCompleted)
				require.False(t, a.Refused)
				require.Equal(t, gasRemaining != 0, a.LocalRefund)
				require.Empty(t, a.RefundSCRHash)
				if gasRemaining == 0 {
					require.Empty(t, a.RefundBeneficiary)
				} else {
					require.Equal(t, local, a.RefundBeneficiary)
				}
			}
		}
	}

	// A detached remote zero-refund observation has only the processing
	// charge, and carries no refund carrier or receiving-credit claim.
	for _, gasLimit := range []uint64{10, 20, 100} {
		tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, GasLimit: gasLimit}
		fee := new(big.Int).SetUint64(2 * (gasLimit - 10))
		a, err := sc.drwaNativeSuccessAccounting(tx, []byte("ordinary calculation label"),
			&vmcommon.VMOutput{}, nil, fee, true)
		require.NoError(t, err)
		require.Equal(t, gasLimit-10, a.ChargedGas)
		require.Equal(t, fee, a.FeeAtomic)
		require.Zero(t, a.RefundGas)
		require.Zero(t, a.RefundAtomic.Sign())
		require.False(t, a.LocalRefund)
		require.Empty(t, a.RefundBeneficiary)
		require.Empty(t, a.RefundSCRHash)
	}
}

// The already computed ordinary fee record after an unavailable computation
// is displayed as a charge, not a new operation attempt or acceptance.
func TestQualR17R50DetachedUnsuccessfulFeeProjection(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	local, remote := make([]byte, 32), make([]byte, 32)
	local[0], remote[0], remote[31] = 1, 1, 1
	for _, row := range []struct {
		sender []byte
		gas    uint64
		fee    int64
	}{{local, 100, 210}, {remote, 90, 180}} {
		tx := &transaction.Transaction{SndAddr: row.sender, GasLimit: 100}
		a, err := sc.drwaNativeRefusalAccounting(tx, []byte("ordinary calculation label"), big.NewInt(row.fee))
		require.NoError(t, err)
		require.Equal(t, row.gas, a.ChargedGas)
		require.Equal(t, big.NewInt(row.fee), a.FeeAtomic)
		require.Zero(t, a.RefundGas)
		require.Zero(t, a.RefundAtomic.Sign())
		require.True(t, a.Refused)
		require.False(t, a.NativeCompleted)
		require.False(t, a.LocalRefund)
		require.Empty(t, a.RefundSCRHash)
	}
}
