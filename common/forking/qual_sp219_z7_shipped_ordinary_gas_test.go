package forking

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// The current ordinary distribution selects its actual gas schedule via the
// native notifier. Verify the full map and late ordinary subscription, not
// individual transaction pricing or execution.
func TestQualSP219Z7ShippedOrdinaryGasSchedule(t *testing.T) {
	dir := "../../cmd/node/config"
	cfg, err := common.LoadEpochConfig(filepath.Join(dir, "enableEpochs.toml"))
	require.NoError(t, err)
	require.Equal(t, []config.GasScheduleByEpochs{{StartEpoch: 0, FileName: "gasScheduleV9.toml"}}, cfg.GasSchedule.GasScheduleByEpochs)
	gasDir := filepath.Join(dir, "gasSchedules")
	want, err := common.LoadGasScheduleConfig(filepath.Join(gasDir, "gasScheduleV9.toml"))
	require.NoError(t, err)
	require.NotEmpty(t, want)
	epochs := NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	g, err := NewGasScheduleNotifier(ArgsNewGasScheduleNotifier{GasScheduleConfig: cfg.GasSchedule, ConfigDir: gasDir, EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{}})
	require.NoError(t, err)
	t.Cleanup(g.UnRegisterAll)
	calls := 0
	g.RegisterNotifyHandler(&mock.GasScheduleSubscribeHandlerStub{GasScheduleChangeCalled: func(got map[string]map[string]uint64) {
		calls++
		require.Equal(t, want, got)
	}})
	require.Equal(t, 1, calls)
	for _, epoch := range []uint32{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			epochs.CheckEpoch(&block.Header{Epoch: epoch})
			require.Equal(t, want, g.LatestGasSchedule())
			require.Equal(t, want, g.LatestGasScheduleCopy())
			require.Equal(t, 1, calls, "one configured schedule remains selected")
			late := 0
			g.RegisterNotifyHandler(&mock.GasScheduleSubscribeHandlerStub{GasScheduleChangeCalled: func(got map[string]map[string]uint64) {
				late++
				require.Equal(t, want, got)
			}})
			require.Equal(t, 1, late)
		})
	}
}
