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
	arg.AcceptPeerTrigger = ready.Load
	arg.EpochProvider = &mock.EpochHandlerStub{MetaEpochCalled: func() uint32 {
		return trigger.MinimumEpochForHarfork - 1
	}}
	hardfork, err := trigger.NewTrigger(arg)
	require.NoError(t, err)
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
	require.False(t, triggered)
	require.Empty(t, recorded)

	ready.Store(true)
	recognized, err = hardfork.TriggerReceived(payload, data, arg.TriggerPubKeyBytes)
	require.NoError(t, err)
	require.True(t, recognized)
	recorded, triggered = hardfork.RecordedTriggerMessage()
	require.True(t, triggered)
	require.Equal(t, payload, recorded)
}
