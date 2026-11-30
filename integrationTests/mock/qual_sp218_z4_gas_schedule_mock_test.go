package mock

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

type qualGasScheduleRecorder struct {
	notifier *GasScheduleNotifierMock
	values   []uint64
	latest   []uint64
}

func (r *qualGasScheduleRecorder) GasScheduleChange(schedule map[string]map[string]uint64) {
	r.values = append(r.values, schedule["fixture"]["cost"])
	r.latest = append(r.latest, r.notifier.LatestGasSchedule()["fixture"]["cost"])
}

func (r *qualGasScheduleRecorder) IsInterfaceNil() bool { return r == nil }

func qualGasSchedule(value uint64) map[string]map[string]uint64 {
	return map[string]map[string]uint64{"fixture": {"cost": value}}
}

func TestQualSP218Z4GasScheduleMockConcurrentNotification(t *testing.T) {
	notifier := NewGasScheduleNotifierMock(qualGasSchedule(0))
	const subscribers = 24
	const changes = 16
	recorders := make([]*qualGasScheduleRecorder, subscribers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range recorders {
		recorders[i] = &qualGasScheduleRecorder{notifier: notifier}
		wg.Add(1)
		go func(recorder *qualGasScheduleRecorder) {
			defer wg.Done()
			<-start
			notifier.RegisterNotifyHandler(recorder)
		}(recorders[i])
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := uint64(1); i <= changes; i++ {
			notifier.ChangeGasSchedule(qualGasSchedule(i))
		}
	}()
	close(start)
	wg.Wait()

	notifier.ChangeGasSchedule(qualGasSchedule(changes + 1))
	require.Len(t, notifier.Handlers, subscribers)
	require.Equal(t, uint64(changes+1), notifier.LatestGasSchedule()["fixture"]["cost"])
	for _, recorder := range recorders {
		require.GreaterOrEqual(t, len(recorder.values), 2, "initial and final notifications")
		require.Equal(t, recorder.values, recorder.latest, "callback sees current schedule")
		require.Equal(t, uint64(changes+1), recorder.values[len(recorder.values)-1])
		for i := 1; i < len(recorder.values); i++ {
			require.Greater(t, recorder.values[i], recorder.values[i-1], "ordered distinct changes")
		}
	}
}

func TestQualSP218Z4GasScheduleMockSequentialCompatibility(t *testing.T) {
	schedule := qualGasSchedule(3)
	notifier := NewGasScheduleNotifierMock(schedule)
	recorder := &qualGasScheduleRecorder{notifier: notifier}
	notifier.RegisterNotifyHandler(recorder)
	require.Equal(t, []uint64{3}, recorder.values)
	// Preserve the existing fixture's returned map identity, not a new copy contract.
	schedule["fixture"]["cost"] = 4
	require.Equal(t, uint64(4), notifier.LatestGasSchedule()["fixture"]["cost"])
	notifier.UnRegisterAll() // existing test mock intentionally does nothing
	notifier.ChangeGasSchedule(qualGasSchedule(5))
	require.Equal(t, []uint64{3, 5}, recorder.values)
	require.Equal(t, recorder.values, recorder.latest)
}
