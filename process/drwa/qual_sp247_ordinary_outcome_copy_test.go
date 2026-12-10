package drwa

import (
	"encoding/json"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached ordinary report value only: this is not a carrier, authentication
// proof, execution result or evidence of an actual returned balance.
func TestQualSP247OrdinaryOutcomeReportCopy(t *testing.T) {
	for _, tc := range []struct {
		name          string
		value, refund *big.Int
	}{
		{"absent_numbers", nil, nil},
		{"explicit_zero", big.NewInt(0), big.NewInt(0)},
		{"wide_numbers", new(big.Int).Lsh(big.NewInt(1), 80), new(big.Int).Lsh(big.NewInt(1), 72)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transfer := vmcommon.OutputTransfer{
				Index: 3, Value: tc.value, GasLimit: 123, GasLocked: 11,
				Data: []byte("ordinary report"), AsyncData: []byte("additional report"),
				SenderAddress: []byte("report source"),
			}
			out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 456, GasRefund: tc.refund,
				OutputAccounts: map[string]*vmcommon.OutputAccount{
					"report destination": {Address: []byte("report destination"), OutputTransfers: []vmcommon.OutputTransfer{transfer}},
					"other report":       {Address: []byte("other report")},
				}}
			before, err := json.Marshal(out)
			require.NoError(t, err)
			a, err := observeBatchOutcome(out)
			require.NoError(t, err)
			b, err := observeBatchOutcome(out)
			require.NoError(t, err)
			require.Equal(t, []byte("report destination"), a.receiver)
			require.Equal(t, transfer, a.transfer)
			require.Equal(t, uint64(456), a.gasRemaining)
			require.Equal(t, tc.refund, a.gasRefund)
			require.Equal(t, a, b)
			a.receiver[0] = 'X'
			a.transfer.Data[0] = 'X'
			a.transfer.AsyncData[0] = 'X'
			a.transfer.SenderAddress[0] = 'X'
			a.transfer.Index++
			a.transfer.GasLimit++
			a.transfer.GasLocked++
			a.gasRemaining++
			if a.transfer.Value != nil {
				a.transfer.Value.SetInt64(99)
			}
			if a.gasRefund != nil {
				a.gasRefund.SetInt64(77)
			}
			after, err := json.Marshal(out)
			require.NoError(t, err)
			require.Equal(t, before, after)
			again, err := observeBatchOutcome(out)
			require.NoError(t, err)
			require.Equal(t, b, again)
		})
	}
}
