package trigger_test

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-go/update/mock"
	"github.com/multiversx/mx-chain-go/update/trigger"
)

// This source is copied unchanged to the upstream and Node worktrees. Reflection
// supplies the Node factory's pre-capture gate when that optional field exists.
func TestY11R5OrdinaryPeerTriggerBeforeCapture(t *testing.T) {
	args := createMockArgHardforkTrigger()
	gate := reflect.ValueOf(&args).Elem().FieldByName("AcceptPeerTrigger")
	if gate.IsValid() {
		gate.Set(reflect.ValueOf(func() bool { return false }))
	}
	args.EpochProvider = &mock.EpochHandlerStub{MetaEpochCalled: func() uint32 {
		return trigger.MinimumEpochForHarfork - 1
	}}
	h, err := trigger.NewTrigger(args)
	if err != nil {
		t.Fatal(err)
	}
	const now = int64(1000)
	h.SetTimeHandler(func() int64 { return now })
	data := []byte(trigger.HardforkTriggerString + trigger.PayloadSeparator +
		hex.EncodeToString([]byte(fmt.Sprint(now))) + trigger.PayloadSeparator +
		hex.EncodeToString([]byte(fmt.Sprint(trigger.MinimumEpochForHarfork))))
	payload := []byte("ordinary peer hardfork trigger")
	recognized, err := h.TriggerReceived(payload, data, args.TriggerPubKeyBytes)
	if err != nil || !recognized {
		t.Fatalf("recognized=%t err=%v", recognized, err)
	}
	got, triggered := h.RecordedTriggerMessage()
	if !triggered || string(got) != string(payload) {
		t.Errorf("ordinary peer trigger lost before capture: triggered=%t payload_equal=%t", triggered, string(got) == string(payload))
	}
}
