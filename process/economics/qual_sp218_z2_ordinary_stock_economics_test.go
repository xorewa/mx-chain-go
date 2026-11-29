package economics

import (
	"math/big"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	statusMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

// Use the unchanged upstream configuration as data, not as runtime settings.
func loadOrdinaryStockEconomics(t *testing.T) (*config.EconomicsConfig, *gasConfigHandler) {
	t.Helper()
	cfg, err := common.LoadEconomicsConfig(filepath.Join("..", "..", "cmd", "node", "config", "economics.toml"))
	require.NoError(t, err)
	require.NotEmpty(t, cfg.FeeSettings.GasLimitSettings)
	normalized, err := newGasConfigHandler(cfg)
	require.NoError(t, err)
	return cfg, normalized
}

func TestQualSP218OrdinaryStockEconomicsRepresentation(t *testing.T) {
	cfg, normalized := loadOrdinaryStockEconomics(t)

	// Compare the numeric representation to the original TOML text fields.
	require.Equal(t, cfg.FeeSettings.MinGasPrice, strconv.FormatUint(normalized.minGasPrice, 10))
	require.Equal(t, cfg.FeeSettings.GasPerDataByte, strconv.FormatUint(normalized.gasPerDataByte, 10))
	supply, ok := new(big.Int).SetString(cfg.GlobalSettings.GenesisTotalSupply, 10)
	require.True(t, ok)
	require.Equal(t, supply.String(), normalized.genesisTotalSupply.String())
	require.Equal(t, cfg.FeeSettings.BlockCapacityOverestimationFactor, normalized.blockCapacityOverestimationFactor)

	expected := append([]config.GasLimitSetting(nil), cfg.FeeSettings.GasLimitSettings...)
	sort.Slice(expected, func(i, j int) bool { return expected[i].EnableEpoch < expected[j].EnableEpoch })
	require.Len(t, normalized.gasLimitSettings, len(expected))
	for i, stock := range expected {
		row := normalized.gasLimitSettings[i]
		require.Equal(t, stock.EnableEpoch, row.gasLimitSettingEpoch)
		require.Equal(t, stock.MinGasLimit, strconv.FormatUint(row.minGasLimit, 10))
		require.Equal(t, stock.MaxGasLimitPerBlock, strconv.FormatUint(row.maxGasLimitPerBlock, 10))
		require.Equal(t, stock.MaxGasLimitPerMiniBlock, strconv.FormatUint(row.maxGasLimitPerMiniBlock, 10))
		require.Equal(t, stock.MaxGasLimitPerMetaBlock, strconv.FormatUint(row.maxGasLimitPerMetaBlock, 10))
		require.Equal(t, stock.MaxGasLimitPerMetaMiniBlock, strconv.FormatUint(row.maxGasLimitPerMetaMiniBlock, 10))
		require.Equal(t, stock.MaxGasLimitPerTx, strconv.FormatUint(row.maxGasLimitPerTx, 10))
	}
}

func TestQualSP218OrdinaryStockEconomicsMetricDisplay(t *testing.T) {
	cfg, normalized := loadOrdinaryStockEconomics(t)
	var values []string
	sink := &statusMock.AppStatusHandlerStub{
		SetUInt64ValueHandler: func(key string, value uint64) {
			require.Equal(t, common.MetricMaxGasPerTransaction, key)
			values = append(values, strconv.FormatUint(value, 10))
		},
	}
	require.NoError(t, normalized.setStatusHandler(sink))
	expected := make([]string, 0, len(cfg.FeeSettings.GasLimitSettings))
	for _, stock := range cfg.FeeSettings.GasLimitSettings {
		normalized.updateGasConfigMetrics(stock.EnableEpoch)
		expected = append(expected, stock.MaxGasLimitPerTx)
	}
	require.Equal(t, expected, values)
}
