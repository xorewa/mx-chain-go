package drwa

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// The classified metachain funding owner uses the native gas notifier.
// Verify that the very same provider can subscribe to the actual shipped
// ordinary schedule without altering ordinary cost data. No tariff is
// manufactured and no class is priced or operation executed.
func TestQualSP279OrdinaryNativeScheduleBinding(t *testing.T) {
	nodeConfig := filepath.Join("..", "..", "cmd", "node", "config")
	config, err := common.LoadEpochConfig(filepath.Join(nodeConfig, "enableEpochs.toml"))
	require.NoError(t, err)
	schedules := config.GasSchedule.GasScheduleByEpochs
	require.Len(t, schedules, 1)
	require.Equal(t, uint32(0), schedules[0].StartEpoch)
	require.Equal(t, "gasScheduleV9.toml", schedules[0].FileName)

	dir := filepath.Join(nodeConfig, "gasSchedules")
	expected, err := common.LoadGasScheduleConfig(filepath.Join(dir, schedules[0].FileName))
	require.NoError(t, err)
	require.Equal(t, uint64(200_000), expected[common.BuiltInCost][core.BuiltInFunctionESDTTransfer])
	require.Equal(t, uint64(50_000), expected[common.BuiltInCost][core.BuiltInFunctionESDTLocalMint])
	require.NotContains(t, expected, CarrierCostSection)

	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	notifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: config.GasSchedule, ConfigDir: dir, EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(notifier.UnRegisterAll)
	require.Equal(t, expected, notifier.LatestGasScheduleCopy())

	provider, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	require.False(t, provider.IsInterfaceNil())
	for _, epoch := range []uint32{0, 1, 2, 3} {
		epochs.CheckEpoch(&block.Header{Epoch: epoch})
		require.Equal(t, expected, notifier.LatestGasScheduleCopy())
		require.Empty(t, provider.entries)
	}
	t.Logf("ordinary native source schedule=%s sections=%d ESDTTransfer=%d ESDTLocalMint=%d",
		schedules[0].FileName, len(expected), expected[common.BuiltInCost][core.BuiltInFunctionESDTTransfer],
		expected[common.BuiltInCost][core.BuiltInFunctionESDTLocalMint])
}
