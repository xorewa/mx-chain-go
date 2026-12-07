package economics_test

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/stretchr/testify/require"
)

// Omitted or inconsistent ordinary local configuration must produce setup errors, not
// a partially usable economics owner. Each case independently reloads the
// shipped file, changes only an in-memory copy and starts no node or operation.
func TestQualF6OrdinaryStockConfigAvailability(t *testing.T) {
	load := func(t *testing.T) economics.ArgsNewEconomicsData {
		t.Helper()
		args := createArgsForEconomicsDataRealFees()
		cfg, err := common.LoadEconomicsConfig(filepath.Join("..", "..", "cmd", "node", "config", "economics.toml"))
		require.NoError(t, err)
		args.Economics = cfg
		return args
	}
	baseline, err := economics.NewEconomicsData(load(t))
	require.NoError(t, err)
	require.NotNil(t, baseline)
	cfg := load(t).Economics
	configuredFactor, err := strconv.ParseUint(cfg.FeeSettings.GasLimitSettings[0].MaxGasHigherFactorAccepted, 10, 64)
	require.NoError(t, err)
	require.Equal(t, configuredFactor, baseline.MaxGasHigherFactorAccepted())
	require.Equal(t, configuredFactor, baseline.MaxGasHigherFactorAcceptedInEpoch(cfg.FeeSettings.GasLimitSettings[0].EnableEpoch))

	tests := []struct {
		name string
		edit func(*economics.ArgsNewEconomicsData)
		err  error
	}{
		{"version_source", func(a *economics.ArgsNewEconomicsData) { a.TxVersionChecker = nil }, process.ErrNilTransactionVersionChecker},
		{"epoch_source", func(a *economics.ArgsNewEconomicsData) { a.EpochNotifier = nil }, process.ErrNilEpochNotifier},
		{"epoch_settings_source", func(a *economics.ArgsNewEconomicsData) { a.EnableEpochsHandler = nil }, process.ErrNilEnableEpochsHandler},
		{"address_converter", func(a *economics.ArgsNewEconomicsData) { a.PubkeyConverter = nil }, process.ErrNilPubkeyConverter},
		{"shard_identity", func(a *economics.ArgsNewEconomicsData) { a.ShardCoordinator = nil }, process.ErrNilShardCoordinator},
		{"reward_schedule", func(a *economics.ArgsNewEconomicsData) { a.Economics.RewardsSettings.RewardsConfigByEpoch = nil }, process.ErrEmptyEpochRewardsConfig},
		{"year_schedule", func(a *economics.ArgsNewEconomicsData) { a.Economics.GlobalSettings.YearSettings = nil }, process.ErrEmptyYearSettings},
		{"gas_schedule", func(a *economics.ArgsNewEconomicsData) { a.Economics.FeeSettings.GasLimitSettings = nil }, process.ErrEmptyGasLimitSettings},
		{"minimum_gas", func(a *economics.ArgsNewEconomicsData) { a.Economics.FeeSettings.GasLimitSettings[0].MinGasLimit = "" }, process.ErrInvalidMinimumGasLimitForTx},
		{"block_gas", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerBlock = ""
		}, process.ErrInvalidMaxGasLimitPerBlock},
		{"miniblock_gas", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMiniBlock = ""
		}, process.ErrInvalidMaxGasLimitPerMiniBlock},
		{"meta_block_gas", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMetaBlock = ""
		}, process.ErrInvalidMaxGasLimitPerMetaBlock},
		{"meta_miniblock_gas", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMetaMiniBlock = ""
		}, process.ErrInvalidMaxGasLimitPerMetaMiniBlock},
		{"transaction_gas", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerTx = ""
		}, process.ErrInvalidMaxGasLimitPerTx},
		{"higher_gas_factor", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasHigherFactorAccepted = ""
		}, process.ErrInvalidMaxGasHigherFactorAccepted},
		{"gas_price", func(a *economics.ArgsNewEconomicsData) { a.Economics.FeeSettings.MinGasPrice = "" }, process.ErrInvalidMinimumGasPrice},
		{"gas_per_byte", func(a *economics.ArgsNewEconomicsData) { a.Economics.FeeSettings.GasPerDataByte = "" }, process.ErrInvalidGasPerDataByte},
		{"genesis_supply", func(a *economics.ArgsNewEconomicsData) { a.Economics.GlobalSettings.GenesisTotalSupply = "" }, process.ErrInvalidGenesisTotalSupply},
		{"sustainability_address", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.RewardsSettings.RewardsConfigByEpoch[0].ProtocolSustainabilityAddress = ""
		}, process.ErrNilProtocolSustainabilityAddress},
		{"ecosystem_address", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.RewardsSettings.RewardsConfigByEpoch[0].EcosystemGrowthAddress = ""
		}, process.ErrNilEcosystemGrowthAddress},
		{"growth_dividend_address", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.RewardsSettings.RewardsConfigByEpoch[0].GrowthDividendAddress = ""
		}, process.ErrNilGrowthDividendAddress},
		{"top_up_gradient", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.RewardsSettings.RewardsConfigByEpoch[0].TopUpGradientPoint = ""
		}, process.ErrInvalidRewardsTopUpGradientPoint},
		// Setup consistency is checked on the local configuration alone.
		{"block_below_minimum", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerBlock = "0"
		}, process.ErrInvalidMaxGasLimitPerBlock},
		{"miniblock_below_minimum", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMiniBlock = "0"
		}, process.ErrInvalidMaxGasLimitPerMiniBlock},
		{"meta_block_below_minimum", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMetaBlock = "0"
		}, process.ErrInvalidMaxGasLimitPerMetaBlock},
		{"meta_miniblock_below_minimum", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerMetaMiniBlock = "0"
		}, process.ErrInvalidMaxGasLimitPerMetaMiniBlock},
		{"transaction_below_minimum", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.FeeSettings.GasLimitSettings[0].MaxGasLimitPerTx = "0"
		}, process.ErrInvalidMaxGasLimitPerTx},
		{"fee_modifier_absent", func(a *economics.ArgsNewEconomicsData) { a.Economics.FeeSettings.GasPriceModifier = 0 }, process.ErrInvalidGasModifier},
		{"inflation_percentage_invalid", func(a *economics.ArgsNewEconomicsData) { a.Economics.GlobalSettings.MinimumInflation = -1 }, process.ErrInvalidInflationPercentages},
		{"year_percentage_invalid", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.GlobalSettings.YearSettings[0].MaximumInflation = -1
		}, process.ErrInvalidInflationPercentages},
		{"reward_percentage_invalid", func(a *economics.ArgsNewEconomicsData) {
			a.Economics.RewardsSettings.RewardsConfigByEpoch[0].LeaderPercentage = -1
		}, process.ErrInvalidRewardsPercentages},
		{"chain_parameters_owner", func(a *economics.ArgsNewEconomicsData) { a.ChainParamsHandler = nil }, process.ErrNilChainParametersHandler},
		{"chain_parameters_schedule", func(a *economics.ArgsNewEconomicsData) {
			a.ChainParamsHandler = &chainParameters.ChainParametersHandlerStub{}
		}, process.ErrEmptyChainParametersConfiguration},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := load(t)
			tc.edit(&args)
			owner, err := economics.NewEconomicsData(args)
			require.ErrorIs(t, err, tc.err)
			require.Nil(t, owner)
		})
	}
	t.Run("api_owner_absent", func(t *testing.T) {
		owner, err := economics.NewAPIEconomicsData(nil)
		require.ErrorIs(t, err, process.ErrNilEconomicsData)
		require.Nil(t, owner)
	})
	t.Run("status_sink_absent", func(t *testing.T) {
		require.ErrorIs(t, baseline.SetStatusHandler(nil), core.ErrNilAppStatusHandler)
	})
	// A fresh load still constructs successfully after all local configuration cases.
	owner, err := economics.NewEconomicsData(load(t))
	require.NoError(t, err)
	require.Equal(t, baseline.MinGasPrice(), owner.MinGasPrice())
}
