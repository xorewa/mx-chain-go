package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS 78 (Claude A's decision (A); owner decisions 29.2 A and 115, Part A
// L5500): an admin leg reserves its destination work and its answer -
// Destination + max(Success, Refund) - and NO Completion; the driver's
// Acknowledge alone pays Completion, from the presenter's gas. The other
// classes, whose outcome the callback itself applies, keep Completion in the
// leg.
func TestQualSP238AnAdminLegReservesNoCompletion(t *testing.T) {
	w := sp232New(t)
	price := sp232Price()
	leg := price.Destination + max(price.Success, price.Refund)
	request := w.limited()
	exact := price.Source + uint64(len(request.Legs))*leg

	quoted, err := w.funding.Quote(AdminEffectCarrierClass, uint32(len(request.Legs)))
	require.NoError(t, err)
	require.Equal(t, exact, quoted, "the source and each leg's destination work and answer")
	w.denied("one unit less than the source and the legs", func() error {
		_, _, e := w.effects.Open(&vmcommon.VMOutput{}, request, exact-1)
		return e
	})
	output := &vmcommon.VMOutput{}
	id, remaining, err := w.effects.Open(output, request, exact)
	require.NoError(t, err)
	require.Zero(t, remaining)
	transfers := sp232Transfers(output)
	require.Len(t, transfers, 3)
	for _, transfer := range transfers {
		require.Equal(t, leg, transfer.GasLimit, "no Completion in the leg")
	}
	funded := w.fundingState(id)
	require.Equal(t, price, funded.Price, "the retained price keeps its Completion entry, for the Acknowledge")

	// The answer brings back the answer's gas only; the reader uses Success.
	answer, err := w.shards[0].deliver(transfers[0])
	require.NoError(t, err)
	require.Equal(t, max(price.Success, price.Refund), answer.GasRemaining)
	used, err := w.effects.Answer(sp238EAnswer(0, answer.GasRemaining, answer.ReturnData...))
	require.NoError(t, err)
	require.Equal(t, price.Success, used)

	// The Acknowledge pays Completion from the presenter's gas, once.
	w.shards[0].settle()
	progress, err := w.effects.Acknowledge(id, 0, w.evidence(w.shards[0], id, 0), price.Completion)
	require.NoError(t, err)
	require.True(t, progress.Applied)
	require.Zero(t, progress.Remaining, "exactly Completion taken")
	_, err = w.shards[1].deliver(transfers[1])
	require.NoError(t, err)
	w.shards[1].settle()
	w.denied("an Acknowledge with less than Completion", func() error {
		_, e := w.effects.Acknowledge(id, 1, w.evidence(w.shards[1], id, 1), price.Completion-1)
		return e
	})

	// A redrive is reserved alike.
	redriven := &vmcommon.VMOutput{}
	remaining, err = w.effects.Redrive(redriven, id, 1, price.Source+leg+3)
	require.NoError(t, err)
	require.EqualValues(t, 3, remaining)
	require.Equal(t, leg, sp232Transfers(redriven)[0].GasLimit)
}

// The other classes keep Completion in the leg: their callback applies the
// outcome (unchanged by DEFECTS 78).
func TestQualSP238TheOtherCarrierClassesKeepCompletionInTheLeg(t *testing.T) {
	price := CarrierPrice{Source: 100, Destination: 40, Success: 7, Refund: 9, Completion: 30}
	for _, class := range []string{RegistryDeltaCarrierClass, BootstrapStateCarrierClass, ActivationStateCarrierClass,
		SetupPhaseCarrierClass, LifecycleSealCarrierClass} {
		reserved := carrierLegPrice(class, price)
		require.Equal(t, price, reserved, class)
	}
	admin := carrierLegPrice(AdminEffectCarrierClass, price)
	require.Equal(t, CarrierPrice{Source: 100, Destination: 40, Success: 7, Refund: 9}, admin)
}
