package trigger_test

import (
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/multiversx/mx-chain-go/update/trigger"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationDefersPeerHardforkTrigger(t *testing.T) {
	arg := createMockArgHardforkTrigger()
	var ready atomic.Bool
	var epochConfirmed func(uint32)
	arg.EpochConfirmedNotifier = &mock.EpochStartNotifierStub{RegisterForEpochChangeConfirmedCalled: func(callback func(uint32)) {
		epochConfirmed = callback
	}}
	arg.AcceptPeerTrigger = ready.Load
	arg.EpochProvider = &mock.EpochHandlerStub{MetaEpochCalled: func() uint32 {
		return trigger.MinimumEpochForHarfork - 1
	}}
	hardfork, err := trigger.NewTrigger(arg)
	require.NoError(t, err)
	closed := 0
	require.NoError(t, hardfork.AddCloser(&mock.CloserStub{CloseCalled: func() error {
		closed++
		return nil
	}}))
	const timestamp = 1000
	hardfork.SetTimeHandler(func() int64 { return timestamp })
	data := []byte(trigger.HardforkTriggerString +
		trigger.PayloadSeparator + hex.EncodeToString([]byte(fmt.Sprint(timestamp))) +
		trigger.PayloadSeparator + hex.EncodeToString([]byte(fmt.Sprint(trigger.MinimumEpochForHarfork))))
	payload := []byte("test trigger")
	recognized, err := hardfork.TriggerReceived(payload, data, arg.TriggerPubKeyBytes)
	require.NoError(t, err)
	require.True(t, recognized)
	recorded, triggered := hardfork.RecordedTriggerMessage()
	require.True(t, triggered, "a valid ordinary peer trigger is recorded before DRWA capture")
	require.Equal(t, payload, recorded)
	epochConfirmed(trigger.MinimumEpochForHarfork)
	require.Zero(t, closed, "pre-capture peer trigger cannot close the node or start export")

	ready.Store(true)
	epochConfirmed(trigger.MinimumEpochForHarfork)
	require.Equal(t, 1, closed, "the retained peer trigger may execute after capture")
	recorded, triggered = hardfork.RecordedTriggerMessage()
	require.True(t, triggered)
	require.Equal(t, payload, recorded)
}

func TestDRWAOriginalGenerationDeferredPeerKeepsReceiptEffects(t *testing.T) {
	arg := createMockArgHardforkTrigger()
	var ready atomic.Bool
	var epochConfirmed func(uint32)
	arg.AcceptPeerTrigger = ready.Load
	arg.EpochConfirmedNotifier = &mock.EpochStartNotifierStub{RegisterForEpochChangeConfirmedCalled: func(callback func(uint32)) {
		epochConfirmed = callback
	}}
	forced, closed := 0, 0
	arg.EpochProvider = &mock.EpochHandlerStub{
		MetaEpochCalled: func() uint32 { return trigger.MinimumEpochForHarfork - 1 },
		ForceEpochStartCalled: func(round uint64) {
			require.EqualValues(t, 12, round)
			forced++
		},
	}
	hardfork, err := trigger.NewTrigger(arg)
	require.NoError(t, err)
	require.NoError(t, hardfork.AddCloser(&mock.CloserStub{CloseCalled: func() error {
		closed++
		return nil
	}}))
	const timestamp = 1000
	hardfork.SetTimeHandler(func() int64 { return timestamp })
	data := trigger.HardforkTriggerString
	for _, field := range []string{fmt.Sprint(timestamp), fmt.Sprint(trigger.MinimumEpochForHarfork), "true", "12"} {
		data += trigger.PayloadSeparator + hex.EncodeToString([]byte(field))
	}
	recognized, err := hardfork.TriggerReceived(nil, []byte(data), arg.TriggerPubKeyBytes)
	require.NoError(t, err)
	require.True(t, recognized)
	require.Equal(t, 1, forced, "ordinary early-epoch request happens on receipt")
	select {
	case <-hardfork.NotifyTriggerReceivedV2():
	default:
		t.Fatal("ordinary heartbeat notification happens on receipt")
	}
	require.Zero(t, closed, "only DRWA-protected close/export waits for capture")
	epochConfirmed(trigger.MinimumEpochForHarfork)
	require.Zero(t, closed)
	ready.Store(true)
	epochConfirmed(trigger.MinimumEpochForHarfork)
	require.Equal(t, 1, closed)
}

func TestDRWAOriginalGenerationPeerGateDoesNotDeferLocalTrigger(t *testing.T) {
	arg := createMockArgHardforkTrigger()
	arg.AcceptPeerTrigger = func() bool { return false }
	var epochConfirmed func(uint32)
	arg.EpochConfirmedNotifier = &mock.EpochStartNotifierStub{RegisterForEpochChangeConfirmedCalled: func(callback func(uint32)) {
		epochConfirmed = callback
	}}
	arg.EpochProvider = &mock.EpochHandlerStub{MetaEpochCalled: func() uint32 {
		return trigger.MinimumEpochForHarfork - 1
	}}
	hardfork, err := trigger.NewTrigger(arg)
	require.NoError(t, err)
	closed := 0
	require.NoError(t, hardfork.AddCloser(&mock.CloserStub{CloseCalled: func() error {
		closed++
		return nil
	}}))
	require.NoError(t, hardfork.Trigger(trigger.MinimumEpochForHarfork, false))
	epochConfirmed(trigger.MinimumEpochForHarfork)
	require.Equal(t, 1, closed, "the DRWA peer gate must not change a local upstream trigger")
}
