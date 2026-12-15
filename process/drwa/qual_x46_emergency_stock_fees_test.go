package drwa

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	converterFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// x46StockEmergencyFees constructs the installed upstream economics owner
// from the shipped node configuration. The joined fixture uses this as an
// independent ceiling check; it does not replace its test VM's fee handler.
func x46StockEmergencyFees(t *testing.T, epoch uint32) process.FeeHandler {
	t.Helper()
	configDir := filepath.Join("..", "..", "cmd", "node", "config")
	main, err := common.LoadMainConfig(filepath.Join(configDir, "config.toml"))
	require.NoError(t, err)
	epochsConfig, err := common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
	require.NoError(t, err)
	economicsConfig, err := common.LoadEconomicsConfig(filepath.Join(configDir, "economics.toml"))
	require.NoError(t, err)
	converter, err := converterFactory.NewPubkeyConverter(main.AddressPubkeyConverter)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	epochNotifier := forking.NewGenericEpochNotifier()
	epochs, err := enablers.NewEnableEpochsHandler(epochsConfig.EnableEpochs, epochNotifier)
	require.NoError(t, err)
	chainParameters, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		ChainParameters:         main.GeneralSettings.ChainParametersByEpoch,
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	fees, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		TxVersionChecker: versioning.NewTxVersionChecker(main.GeneralSettings.MinTransactionVersion),
		Economics:        economicsConfig, ChainParamsHandler: chainParameters,
		EpochNotifier: epochNotifier, EnableEpochsHandler: epochs,
		PubkeyConverter: converter, ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	epochNotifier.CheckEpoch(&block.Header{Epoch: epoch})
	return fees
}

// x46StockEmergencyWorkPricer uses the same native operation-count conversion
// as the existing carrier measurements, with coefficients read from the
// shipped epoch-selected gas schedule rather than from a test constant.
func x46StockEmergencyWorkPricer(t *testing.T, epoch uint32) func(sp237Work) uint64 {
	t.Helper()
	configDir := filepath.Join("..", "..", "cmd", "node", "config")
	epochsConfig, err := common.LoadEpochConfig(filepath.Join(configDir, "enableEpochs.toml"))
	require.NoError(t, err)
	var scheduleFile string
	for _, entry := range epochsConfig.GasSchedule.GasScheduleByEpochs {
		if entry.StartEpoch <= epoch {
			scheduleFile = entry.FileName
		}
	}
	require.NotEmpty(t, scheduleFile)
	schedule, err := common.LoadGasScheduleConfig(filepath.Join(configDir, "gasSchedules", scheduleFile))
	require.NoError(t, err)
	value := func(section, name string) uint64 {
		t.Helper()
		require.Contains(t, schedule, section)
		require.Contains(t, schedule[section], name)
		return schedule[section][name]
	}
	save := value(common.BuiltInCost, "SaveKeyValue")
	load := value(common.BuiltInCost, "TrieLoadPerNode")
	writeByte := value("BaseOperationCost", "PersistPerByte") + value("BaseOperationCost", "StorePerByte")
	readByte := value("BaseOperationCost", "DataCopyPerByte")
	t.Logf("R2 STOCK gas-schedule=%s save=%d load=%d write-byte=%d read-byte=%d",
		scheduleFile, save, load, writeByte, readByte)
	return func(w sp237Work) uint64 {
		return uint64(w.Writes)*save + uint64(w.WrittenBytes)*writeByte +
			uint64(w.Reads)*load + uint64(w.ReadBytes)*readByte
	}
}
