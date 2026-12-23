package trigger_test

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/multiversx/mx-chain-go/update/trigger"
)

// Production peer authentication calls TriggerReceived with a nil payload.
// After capture admits the peer trigger, the ordinary heartbeat notification
// must remain available. The source is byte-identical on upstream and Node.
func TestY11R5DeferredPeerHeartbeatNotifiedAfterCapture(t *testing.T) {
	args := createMockArgHardforkTrigger()
	var admitted atomic.Bool
	gate := reflect.ValueOf(&args).Elem().FieldByName("AcceptPeerTrigger")
	if gate.IsValid() {
		gate.Set(reflect.ValueOf(admitted.Load))
	}
	args.EpochProvider = &mock.EpochHandlerStub{MetaEpochCalled: func() uint32 { return trigger.MinimumEpochForHarfork - 1 }}
	h, err := trigger.NewTrigger(args)
	if err != nil {
		t.Fatal(err)
	}
	const now = int64(1000)
	h.SetTimeHandler(func() int64 { return now })
	data := []byte(trigger.HardforkTriggerString + trigger.PayloadSeparator +
		hex.EncodeToString([]byte(fmt.Sprint(now))) + trigger.PayloadSeparator +
		hex.EncodeToString([]byte(fmt.Sprint(trigger.MinimumEpochForHarfork))))
	recognized, err := h.TriggerReceived(nil, data, args.TriggerPubKeyBytes)
	if err != nil || !recognized {
		t.Fatalf("recognized=%t err=%v", recognized, err)
	}
	admitted.Store(true)
	select {
	case <-h.NotifyTriggerReceivedV2():
	default:
		t.Error("valid ordinary peer trigger was not notified to heartbeat after capture admission")
	}
}

func TestY11R5DeferredPeerEarlyEpochActionAfterCapture(t *testing.T) {
	args := createMockArgHardforkTrigger()
	var admitted atomic.Bool
	gate := reflect.ValueOf(&args).Elem().FieldByName("AcceptPeerTrigger")
	if gate.IsValid() {
		gate.Set(reflect.ValueOf(admitted.Load))
	}
	forced := 0
	args.EpochProvider = &mock.EpochHandlerStub{
		MetaEpochCalled: func() uint32 { return trigger.MinimumEpochForHarfork - 1 },
		ForceEpochStartCalled: func(round uint64) {
			if round != 12 {
				t.Errorf("round=%d", round)
			}
			forced++
		},
	}
	h, err := trigger.NewTrigger(args)
	if err != nil {
		t.Fatal(err)
	}
	const now = int64(1000)
	h.SetTimeHandler(func() int64 { return now })
	fields := []string{fmt.Sprint(now), fmt.Sprint(trigger.MinimumEpochForHarfork), "true", "12"}
	data := trigger.HardforkTriggerString
	for _, field := range fields {
		data += trigger.PayloadSeparator + hex.EncodeToString([]byte(field))
	}
	recognized, err := h.TriggerReceived(nil, []byte(data), args.TriggerPubKeyBytes)
	if err != nil || !recognized {
		t.Fatalf("recognized=%t err=%v", recognized, err)
	}
	admitted.Store(true)
	if forced != 1 {
		t.Errorf("valid ordinary peer early-epoch action after admission: got %d, want 1", forced)
	}
}
