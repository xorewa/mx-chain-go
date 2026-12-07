package sync_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/sync"
	"github.com/stretchr/testify/require"
)

func TestR38StandardTokenBootstrapRequiresRuntimeComponents(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(*sync.ArgMetaBootstrapper)
		want   error
	}{
		{"epoch trigger", func(a *sync.ArgMetaBootstrapper) { a.EpochStartTrigger = nil }, process.ErrNilEpochStartTrigger},
		{"execution manager", func(a *sync.ArgMetaBootstrapper) { a.ExecutionManager = nil }, process.ErrNilExecutionManager},
		{"history", func(a *sync.ArgMetaBootstrapper) { a.HistoryRepo = nil }, process.ErrNilHistoryRepository},
		{"scheduled transactions", func(a *sync.ArgMetaBootstrapper) { a.ScheduledTxsExecutionHandler = nil }, process.ErrNilScheduledTxsExecutionHandler},
		{"rounds", func(a *sync.ArgMetaBootstrapper) { a.EnableRoundsHandler = nil }, process.ErrNilEnableRoundsHandler},
		{"epoch handler", func(a *sync.ArgMetaBootstrapper) { a.EpochHandler = nil }, process.ErrNilEpochHandler},
		{"epoch bootstrapper", func(a *sync.ArgMetaBootstrapper) { a.EpochBootstrapper = nil }, process.ErrNilEpochStartTrigger},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := CreateMetaBootstrapMockArguments()
			tc.remove(&args)
			boot, err := sync.NewMetaBootstrap(args)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, boot)
		})
	}
}
