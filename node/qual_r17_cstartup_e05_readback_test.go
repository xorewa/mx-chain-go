package node

import (
	"fmt"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/stretchr/testify/require"
)

// M3/M4: compare the managed startup result to independent instances of the
// upstream handlers built from the same loaded configuration. These are
// configuration observations, not admitted block or execution outcomes.
func r17CStartupNativeScheduleReadback(t *testing.T, cfg *config.Configs, candidate *factoryCore.DRWAConfigurationCandidate) {
	t.Helper()
	epochNotifier := forking.NewGenericEpochNotifier()
	defer epochNotifier.UnRegisterAll()
	roundNotifier := forking.NewGenericRoundNotifier()
	epochs, err := enablers.NewEnableEpochsHandler(cfg.EpochConfig.EnableEpochs, epochNotifier)
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*cfg.RoundConfig, roundNotifier)
	require.NoError(t, err)
	gotEpochs, gotRounds := candidate.ActivationInventory()
	require.Equal(t, epochs.GetAllEnableEpochs(), gotEpochs)
	require.Equal(t, rounds.GetAllEnableRounds(), gotRounds)

	// Approved E05 (Part A 603–616) and the selected ordinary processor
	// support in the fixture's existing managed configuration. No schedule
	// is selected or varied here: each coordinate derives from loaded data.
	enforcement := candidate.EnforcementEpoch()
	require.Positive(t, enforcement)
	supernovaEpoch := epochs.GetActivationEpoch(common.SupernovaFlag)
	supernovaRound := rounds.GetActivationRound(common.SupernovaRoundFlag)
	require.Positive(t, supernovaEpoch)
	require.Positive(t, supernovaRound)
	require.GreaterOrEqual(t, enforcement, supernovaEpoch)
	require.LessOrEqual(t, epochs.GetActivationEpoch(common.DynamicESDTFlag), epochs.GetActivationEpoch(common.ESDTFlag))
	for _, epoch := range []uint32{enforcement, enforcement + 1} {
		for _, flag := range []nativeCore.EnableEpochFlag{
			common.SupernovaFlag, common.AndromedaFlag, common.DynamicESDTFlag,
			common.ESDTFlag, common.NFTStopCreateFlag,
			common.SetGuardianFlag, common.EGLDInESDTMultiTransferFlag,
			common.ManagedCryptoAPIsFlag, common.ESDTNFTImprovementV1Flag,
			common.KeepExecOrderOnCreatedSCRsFlag,
			common.SCProcessorV2Flag, common.RelayedTransactionsV3Flag,
			common.RelayedTransactionsV3FixESDTTransferFlag, common.FixRelayedBaseCostFlag,
			common.FixRelayedMoveBalanceToNonPayableSCFlag,
		} {
			require.True(t, epochs.IsFlagDefined(flag), string(flag))
			require.True(t, epochs.IsFlagEnabledInEpoch(flag, epoch), string(flag))
		}
		require.True(t, epochs.IsFlagDefined(common.GlobalMintBurnFlag))
		require.False(t, epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, epoch))
	}
	// E05 specifically requires the cleanup boundary to be observed. The
	// selected managed loader does not declare a registerMetaESDT path
	// (nodeRunner.go's DRWAConfigurationSupport); observe its native setting
	// without conferring support or calling that registration endpoint.
	for _, item := range []struct {
		flag  nativeCore.EnableEpochFlag
		start uint32
	}{
		{common.ESDTMetadataContinuousCleanupFlag, cfg.EpochConfig.EnableEpochs.ESDTMetadataContinuousCleanupEnableEpoch},
		{common.MetaESDTSetFlag, cfg.EpochConfig.EnableEpochs.MetaESDTSetEnableEpoch},
		{common.SCProcessorV2Flag, cfg.EpochConfig.EnableEpochs.SCProcessorV2EnableEpoch},
	} {
		require.True(t, epochs.IsFlagDefined(item.flag))
		require.Equal(t, item.start, epochs.GetActivationEpoch(item.flag))
		if item.start > 0 {
			require.False(t, epochs.IsFlagEnabledInEpoch(item.flag, item.start-1), string(item.flag))
		}
		require.True(t, epochs.IsFlagEnabledInEpoch(item.flag, item.start), string(item.flag))
	}
	// M4: user-visible configuration outcome only. Assert the native joint
	// predicate, and the exact error for the ordinary inactive coordinates.
	for _, epoch := range []uint32{supernovaEpoch - 1, supernovaEpoch, enforcement, enforcement + 1} {
		for _, round := range []uint64{supernovaRound - 1, supernovaRound, supernovaRound + 1} {
			nativeWant := epoch >= supernovaEpoch && round >= supernovaRound
			require.Equal(t, nativeWant, common.IsAsyncExecutionEnabledForEpochAndRound(epochs, rounds, epoch, round))
			want := epoch >= enforcement && nativeWant
			require.Equal(t, want, candidate.Enabled(epoch, round))
			if want {
				require.NoError(t, candidate.CheckEnforcedBlock(epoch, round))
			} else {
				require.EqualError(t, candidate.CheckEnforcedBlock(epoch, round),
					fmt.Sprintf("DRWA is inactive for epoch %d round %d", epoch, round))
			}
		}
	}
}
