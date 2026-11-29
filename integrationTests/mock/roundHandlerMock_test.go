package mock

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRoundHandlerMockConcurrentIndex(t *testing.T) {
	mock := &RoundHandlerMock{TimeStampField: time.Unix(10, 0), TimeDurationField: time.Second}
	mock.SetIndex(10)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for i := int64(11); i <= 100; i++ {
			mock.SetIndex(i)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 100; i++ {
			_ = mock.Index()
			_ = mock.IndexForCurrentTime()
		}
	}()
	close(start)
	wg.Wait()
	require.Equal(t, int64(100), mock.Index())
	mock.RevertOneRound()
	require.Equal(t, int64(99), mock.IndexForCurrentTime())
	require.Equal(t, time.Unix(9, 0), mock.TimeStamp())
}
