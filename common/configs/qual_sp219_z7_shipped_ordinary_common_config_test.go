package configs_test

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/configs"
	"github.com/multiversx/mx-chain-go/common/graceperiod"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Use the shipped ordinary main file directly. These are local configuration
// getters, not chronology, networking, block production or startup.
func TestQualSP219Z7ShippedOrdinaryCommonConfigReadback(t *testing.T) {
	cfg, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	gs := cfg.GeneralSettings
	handler, err := configs.NewCommonConfigsHandler(gs.EpochStartConfigsByEpoch, gs.EpochStartConfigsByRound, gs.ConsensusConfigsByEpoch, gs.ConsensusConfigsByRound, false)
	require.NoError(t, err)
	grace, err := graceperiod.NewEpochChangeGracePeriod(gs.EpochChangeGracePeriodByEpoch)
	require.NoError(t, err)

	for _, point := range []struct {
		epoch, changeGrace, startGrace, chronologyWait uint32
	}{
		{0, 5, 25, 10}, {1, 10, 25, 10}, {2, 100, 250, 100}, {3, 100, 250, 100},
	} {
		t.Run(fmt.Sprintf("epoch_%d", point.epoch), func(t *testing.T) {
			got, err := grace.GetGracePeriodForEpoch(point.epoch)
			require.NoError(t, err)
			require.Equal(t, point.changeGrace, got)
			require.Equal(t, point.startGrace, handler.GetGracePeriodRoundsByEpoch(point.epoch))
			require.Equal(t, point.chronologyWait, handler.GetNumRoundsToWaitBeforeSignalingChronologyStuck(point.epoch))
		})
	}
	before := config.ConsensusConfigByRound{EnableRound: 0, ProcessingThresholdPercent: 85, SubroundsTiming: []config.SubroundTiming{
		{StartTime: 0, EndTime: 0.05}, {StartTime: 0.05, EndTime: 0.25}, {StartTime: 0.25, EndTime: 0.85}, {StartTime: 0.85, EndTime: 0.95},
	}}
	after := config.ConsensusConfigByRound{EnableRound: 440, ProcessingThresholdPercent: 85, SubroundsTiming: []config.SubroundTiming{
		{StartTime: 0, EndTime: 0.05}, {StartTime: 0.05, EndTime: 0.35}, {StartTime: 0.35, EndTime: 0.65}, {StartTime: 0.65, EndTime: 0.95},
	}}
	require.Equal(t, []config.ConsensusConfigByRound{before, after}, gs.ConsensusConfigsByRound)
	for _, point := range []struct {
		round     uint64
		maxRounds uint32
		timing    config.ConsensusConfigByRound
	}{
		{0, 50, before}, {439, 50, before}, {440, 500, after}, {441, 500, after},
	} {
		t.Run(fmt.Sprintf("round_%d", point.round), func(t *testing.T) {
			require.Equal(t, point.maxRounds, handler.GetMaxRoundsWithoutCommittedStartInEpochBlockInRound(point.round))
			require.Equal(t, point.timing, handler.GetSubroundsTimingByRound(point.round))
			require.Equal(t, point.timing.EnableRound, handler.GetActiveTimingBoundaryRound(point.round))
		})
	}
}
