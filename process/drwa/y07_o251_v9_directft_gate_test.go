package drwa

import (
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// This records the actual installed V9 admission outcome for signed, encoded
// first-plain-FT originals. It cannot report phase gas: V9 has no funded
// DIRECT_TRANSFER price, so no source debit or later route phase is reached.
func TestY07O251V9DirectFTPriceGate(t *testing.T) {
	schedule, err := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
	require.NoError(t, err)
	require.Empty(t, schedule[CarrierCostSection], "installed V9 has no DRWA carrier tariff")
	require.EqualValues(t, 200000, schedule[common.BuiltInCost][core.BuiltInFunctionESDTTransfer])
	notifier := &sp279Notifier{schedule: schedule}
	pricing, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	maximum := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	for _, tc := range []struct {
		name     string
		quantity *big.Int
		width    int
		want     error
	}{
		{name: "minimum-one-byte", quantity: big.NewInt(1), width: 1, want: ErrCarrierFunding},
		{name: "maximum-32-byte", quantity: maximum, width: 32, want: ErrCarrierFunding},
		{name: "over-limit-33-byte", quantity: new(big.Int).Add(maximum, big.NewInt(1)), width: 33, want: errDirectHolderRoute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
				key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
				gasPrice: fee.MinGasPrice(), gasExtra: builtInCost, quantity: tc.quantity,
				priceSource: pricing,
			})
			require.Equal(t, tc.quantity.Bytes(), w.input().Arguments[1], "use the signed original's encoded amount")
			require.Equal(t, tc.width, len(w.input().Arguments[1]))
			resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
				Setup: w.setup, Funding: w.funding, Source: w.source, DataBytes: 512, BaselineBytes: 64,
			})
			require.NoError(t, err)
			owner, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
				Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: notifier,
				Continuation: resources, RecordBytes: claudeDirectFTLimits.recordBytes, AmountBytes: 32,
			})
			require.NoError(t, err)
			balanceBefore := x25SourceBalance(t, w)
			journalBefore := w.store.JournalLen()
			for repeat := 1; repeat <= 5; repeat++ {
				start := time.Now()
				_, err = owner.VerifyNativeDirectFTSource(w.selected().header, w.binding, w.auth,
					&nativeOriginalHolderPolicy{}, w.destination, w.quantity, directHolderHeads{})
				elapsed := time.Since(start)
				require.ErrorIs(t, err, tc.want)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				require.Equal(t, journalBefore, w.store.JournalLen(), "price/width refusal must not open a debit journal")
				require.Equal(t, balanceBefore, x25SourceBalance(t, w), "price/width refusal must not debit the holder")
				t.Logf("Y07_O251_V9_GATE case=%s repeat=%d amount_bytes=%d result=%v gate_elapsed_ns=%d source_debit=false phase_gas=UNOBSERVED",
					tc.name, repeat, tc.width, tc.want, elapsed.Nanoseconds())
			}
		})
	}
}
