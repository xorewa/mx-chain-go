package components

import (
	"bytes"
	"io"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// maxIdleSyncGoroutinesPerSecond bounds the goroutines a single idle core
// components holder may create. A zero NTP sync period makes the real
// syncTime loop spin and start one singleflight goroutine per iteration
// (measured at about 7*10^5 per second), so any small bound tells the two apart.
const maxIdleSyncGoroutinesPerSecond = 1000

func newestGoroutineID(t *testing.T) int64 {
	ch := make(chan int64)
	go func() {
		buf := make([]byte, 64)
		n := runtime.Stack(buf, false)
		fields := bytes.Fields(buf[:n])
		if len(fields) < 2 {
			ch <- -1
			return
		}
		id, err := strconv.ParseInt(string(fields[1]), 10, 64)
		if err != nil {
			id = -1
		}
		ch <- id
	}()
	id := <-ch
	require.Positive(t, id)
	return id
}

func TestGetGeneralConfig_NTPConfigHasNoHostsAndAPositiveSyncPeriod(t *testing.T) {
	cfg := GetGeneralConfig()

	require.Empty(t, cfg.NTPConfig.Hosts)
	require.Positive(t, cfg.NTPConfig.SyncPeriodSeconds)
}

func TestGetCoreComponents_NTPSyncLoopDoesNotSpin(t *testing.T) {
	coreComponents := GetCoreComponents()
	require.NotNil(t, coreComponents)
	closer, ok := coreComponents.(io.Closer)
	require.True(t, ok)
	defer func() {
		require.NoError(t, closer.Close())
	}()

	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	first := newestGoroutineID(t)
	time.Sleep(time.Second)
	last := newestGoroutineID(t)
	perSecond := float64(last-first) / time.Since(start).Seconds()

	require.Less(t, perSecond, float64(maxIdleSyncGoroutinesPerSecond))
}
