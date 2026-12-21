package factory

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common/configs"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

// maxIdleStatusWritesPerSecond bounds the status writes of idle flood
// preventers. A zero IntervalInSeconds makes each reset loop spin and write
// the quota statistics without pause, which exceeds any small bound.
const maxIdleStatusWritesPerSecond = 1000

func TestNewP2PAntiFloodComponents_DefaultTestConfigDoesNotSpinTheResetLoops(t *testing.T) {
	t.Parallel()

	defaultConfig := testscommon.GetDefaultAntifloodConfig()
	for _, byRound := range defaultConfig.ConfigsByRound {
		require.Positive(t, byRound.FastReacting.IntervalInSeconds)
		require.Positive(t, byRound.SlowReacting.IntervalInSeconds)
		require.Positive(t, byRound.OutOfSpecs.IntervalInSeconds)
	}

	handler, err := configs.NewAntifloodConfigsHandler(defaultConfig, &epochNotifier.RoundNotifierStub{})
	require.NoError(t, err)

	numWrites := atomic.Uint64{}
	ash := &statusHandler.AppStatusHandlerStub{
		SetUInt64ValueHandler: func(_ string, _ uint64) {
			numWrites.Add(1)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err = NewP2PAntiFloodComponents(ctx, config.Config{}, ash, currentPid, handler)
	require.NoError(t, err)

	start := time.Now()
	first := numWrites.Load()
	time.Sleep(time.Second)
	perSecond := float64(numWrites.Load()-first) / time.Since(start).Seconds()

	require.Less(t, perSecond, float64(maxIdleStatusWritesPerSecond))
}
