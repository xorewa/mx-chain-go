package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"
)

// covSixSwitchingSchedule serves the selected gas schedule for the first
// reads and a changed one afterwards: a schedule that changes between the
// terminal readiness check and the source finish.
type covSixSwitchingSchedule struct {
	core.GasScheduleNotifier
	after map[string]map[string]uint64
	keep  int
	reads int
}

func (s *covSixSwitchingSchedule) LatestGasSchedule() map[string]map[string]uint64 {
	s.reads++
	if s.reads > s.keep {
		return s.after
	}
	return s.GasScheduleNotifier.LatestGasSchedule()
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The source finish recomputes the native remainder from the schedule it
// reads itself. When that schedule no longer leaves the exact retained
// partition after the native built-in (a higher built-in cost, or none), the
// finish refuses as underfunded even though readiness passed.
func TestQualClaudeSixDirectFTFinishRefusesAScheduleChangedAfterReadiness(t *testing.T) {
	signerKey, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	w := newClaudeDirectFTSourceWorldWithOptions(t, nil, false, &x40SourceOriginalOptions{
		key: signerKey, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
		gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590, price: &price,
	})
	w.price = price
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: w.price})})
	require.NoError(t, err)
	w.funding.args.Prices = prices
	w.payload = bytes.Clone(w.facts.OriginalHash)
	_, identity := w.identity(t)
	readiness := &x40SourceReadinessSpecimen{}
	selected := qualNativeCreateMockGasScheduleNotifierWithCustomGasSchedule(func(gasMap wasmConfig.GasScheduleMap) {
		gasMap["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = builtInCost
	})
	owner, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
		Setup: w.setup, Holder: w.c.a, Funding: w.funding,
		GasSchedule: selected, Continuation: readiness,
		RecordBytes: claudeDirectFTLimits.recordBytes, AmountBytes: claudeDirectFTLimits.amountBytes,
	})
	require.NoError(t, err)
	reservation := CarrierReservation{Identity: w.priceIdentity(t), Price: w.price,
		Legs: 1, LegGas: 590, Total: 1590, Remaining: builtInCost}
	require.NoError(t, owner.FinishNativeDirectFTSource(w.ctx, w.tx, w.auth, identity, reservation, reservation.Total),
		"the unchanged schedule leaves exactly the retained partition")

	changed := func(cost uint64, present bool) map[string]map[string]uint64 {
		out := make(map[string]map[string]uint64)
		for name, costs := range selected.LatestGasSchedule() {
			out[name] = make(map[string]uint64, len(costs))
			for key, value := range costs {
				out[name][key] = value
			}
		}
		if present {
			out["BuiltInCost"][core.BuiltInFunctionESDTTransfer] = cost
		} else {
			delete(out["BuiltInCost"], core.BuiltInFunctionESDTTransfer)
		}
		return out
	}
	for name, after := range map[string]map[string]map[string]uint64{
		"higher built-in cost":    changed(builtInCost+1, true),
		"built-in cost withdrawn": changed(0, false),
	} {
		t.Run(name, func(t *testing.T) {
			// Readiness reads the schedule twice (its own check and the
			// remainder bound); the finish's own read sees the change.
			switching := &covSixSwitchingSchedule{GasScheduleNotifier: selected, after: after, keep: 2}
			owner.args.GasSchedule = switching
			defer func() { owner.args.GasSchedule = selected }()
			calls := readiness.calls
			err := owner.FinishNativeDirectFTSource(w.ctx, w.tx, w.auth, identity, reservation, reservation.Total)
			require.ErrorIs(t, err, ErrCarrierUnderfunded)
			require.Equal(t, calls+1, readiness.calls, "readiness passed on the selected schedule")
			require.Equal(t, 3, switching.reads)
		})
	}
	require.NoError(t, owner.FinishNativeDirectFTSource(w.ctx, w.tx, w.auth, identity, reservation, reservation.Total))
}
