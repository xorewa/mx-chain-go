package drwa

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// The admitted Q01 synthetic Destination tariff is 300 units, separate from
// the installed V9 native ESDTTransfer's 200000-unit baseline charge. Exercise
// the actual native recipient credit and position owner at the admitted
// allocation. The source effect and position inputs remain labelled fixtures;
// this does not establish the full funded route or economic refund.
func TestX40Q01R3InstalledDestinationGasSplit(t *testing.T) {
	control := newClaudeCovRecipientWorld(t)
	controlOut, controlErr := control.credit(control.creditCall(t))
	require.NoError(t, controlErr, "same native credit succeeds under the older synthetic test schedule")
	require.NotNil(t, controlOut)
	r := newClaudeCovRecipientWorld(t)
	configDir := filepath.Join("..", "..", "cmd", "node", "config")
	epochConfig, err := common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
	require.NoError(t, err)
	epochNotifier := forking.NewGenericEpochNotifier()
	t.Cleanup(epochNotifier.UnRegisterAll)
	schedule, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: epochConfig.GasSchedule, ConfigDir: filepath.Join(configDir, "gasSchedules"),
		EpochNotifier: epochNotifier, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(schedule.UnRegisterAll)
	r.owner.args.GasSchedule = schedule
	require.EqualValues(t, 300, r.s.price.Destination)
	charge := schedule.LatestGasSchedule()["BuiltInCost"][core.BuiltInFunctionESDTTransfer]
	require.EqualValues(t, 200000, charge)
	require.Greater(t, charge, r.s.price.Destination)
	out, err := r.credit(r.creditCall(t))
	require.NoError(t, err)
	require.NotNil(t, out)
	require.True(t, plainFTNativeOutput(out, r.s.price.Destination))
	require.EqualValues(t, 4, r.balance(t, r.dest).Uint64())
	t.Logf("X40_Q01_R3_DESTINATION installed_v9_builtin=%d admitted_adapter_allocation=%d output_remaining=%d", charge, r.s.price.Destination, out.GasRemaining)
}
