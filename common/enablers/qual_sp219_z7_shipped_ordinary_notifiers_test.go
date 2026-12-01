package enablers_test

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// Use the actual ordinary shipped activation files and real notification
// owners; observe current predicates, not just a static declaration table.
// Detached header metadata is the only input; no block processing occurs.
func TestQualSP219Z7ShippedOrdinaryNotifierFlags(t *testing.T) {
	epochCfg, err := common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	roundCfg, err := common.LoadRoundConfig("../../cmd/node/config/enableRounds.toml")
	require.NoError(t, err)
	epochNotifier := forking.NewGenericEpochNotifier()
	roundNotifier := forking.NewGenericRoundNotifier()
	t.Cleanup(epochNotifier.UnRegisterAll)
	t.Cleanup(roundNotifier.UnRegisterAll)
	epochs, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochNotifier)
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*roundCfg, roundNotifier)
	require.NoError(t, err)
	fields := []struct {
		flag     core.EnableEpochFlag
		at       uint32
		negative bool
	}{
		{common.SupernovaFlag, 2, false},
		{common.DynamicESDTFlag, 1, false},
		{common.ESDTFlag, 1, false},
		{common.MetaESDTSetFlag, 1, false},
		{common.GlobalMintBurnFlag, 1, true},
		{common.NFTStopCreateFlag, 1, false},
		{common.SetGuardianFlag, 1, false},
		{common.EGLDInESDTMultiTransferFlag, 1, false},
		{common.ESDTMetadataContinuousCleanupFlag, 1, false},
		{common.SCProcessorV2Flag, 1, false},
		{common.RelayedTransactionsV3Flag, 1, false},
		{common.RelayedTransactionsV3FixESDTTransferFlag, 1, false},
		{common.FixRelayedBaseCostFlag, 1, false},
		{common.FixRelayedMoveBalanceToNonPayableSCFlag, 1, false},
		{common.ManagedCryptoAPIsFlag, 1, false},
		{common.ESDTNFTImprovementV1Flag, 1, false},
		{common.BuiltInFunctionsFlag, 0, false},
		{common.FixDataTrieLeafValidationFlag, 1, false},
		{common.FixCorrectSmallIntAndGasLimitsFlag, 2, false},
		{common.OutputRollbackOnDestContextFlag, 2, false},
		{common.KeepReturnDataOnAsyncTransferCallbackFlag, 2, false},
		{common.KeepExecOrderOnCreatedSCRsFlag, 1, false},
	}
	assertCurrent := func(t *testing.T, epoch uint32, round uint64) {
		t.Helper()
		require.Equal(t, epoch, epochs.GetCurrentEpoch())
		require.Equal(t, round, rounds.GetCurrentRound())
		for _, field := range fields {
			want := epoch >= field.at
			if field.negative {
				want = epoch < field.at
			}
			require.True(t, epochs.IsFlagDefined(field.flag), string(field.flag))
			require.Equal(t, field.at, epochs.GetActivationEpoch(field.flag), string(field.flag))
			require.Equal(t, want, epochs.IsFlagEnabled(field.flag), string(field.flag))
			require.Equal(t, want, epochs.IsFlagEnabledInEpoch(field.flag, epoch), string(field.flag))
		}
		require.Equal(t, uint64(440), rounds.GetActivationRound(common.SupernovaRoundFlag))
		require.Equal(t, round >= 440, rounds.IsFlagEnabled(common.SupernovaRoundFlag))
		require.Equal(t, epoch >= 2 && round >= 440, common.IsAsyncExecutionEnabled(epochs, rounds))
		require.Equal(t, epoch >= 2 && round >= 440, common.IsAsyncExecutionEnabledForEpochAndRound(epochs, rounds, epoch, round))
	}
	for _, point := range []struct {
		epoch uint32
		round uint64
	}{{0, 0}, {1, 220}, {2, 439}, {2, 440}, {2, 441}, {3, 660}} {
		t.Run(fmt.Sprintf("epoch_%d_round_%d", point.epoch, point.round), func(t *testing.T) {
			h := &block.Header{Epoch: point.epoch, Round: point.round}
			epochNotifier.CheckEpoch(h)
			roundNotifier.CheckRound(h)
			assertCurrent(t, point.epoch, point.round)
			// A new ordinary consumer registered at the current coordinate
			// receives the same flags through the real notifier registrations.
			lateEpochs, err := enablers.NewEnableEpochsHandler(epochCfg.EnableEpochs, epochNotifier)
			require.NoError(t, err)
			lateRounds, err := enablers.NewEnableRoundsHandler(*roundCfg, roundNotifier)
			require.NoError(t, err)
			require.Equal(t, point.epoch, lateEpochs.GetCurrentEpoch())
			require.Equal(t, point.round, lateRounds.GetCurrentRound())
			for _, field := range fields {
				require.Equal(t, epochs.IsFlagEnabled(field.flag), lateEpochs.IsFlagEnabled(field.flag), string(field.flag))
			}
			require.Equal(t, common.IsAsyncExecutionEnabled(epochs, rounds), common.IsAsyncExecutionEnabled(lateEpochs, lateRounds))
		})
	}
}
