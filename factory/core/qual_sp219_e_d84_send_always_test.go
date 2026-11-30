package core

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// DEFECTS 84 (SP2-19 E05 row 09, Lane E). ESDTMetadataContinuousCleanupEnable
// Epoch also activates SendAlwaysFlag (common/enablers L570-572), and
// OptimizeNFTStoreEnableEpoch activates SaveToSystemAccountFlag (L416-418).
// While DRWA is enforced and the second is on without the first, the hook
// refuses every failed transaction's NFT metadata save as a DRWA execution
// error (process/smartContract/hooks/drwaBuiltInAdmission.go L71-79), and the
// block preprocessor returns that error for the block (process/block/
// preprocess/transactions.go L954): ordinary failed transactions included,
// measured on the SP2-18 shard world (evidence sp2_19_e05_e_20261130). Plan
// W01 L474: "reject ... incompatible epoch/round combinations before
// configuration admission". So admission refuses such a configuration, naming
// SendAlwaysFlag, and admits it when SendAlwaysFlag is active at enforcement
// or SaveToSystemAccountFlag cannot be active while it is not.
func TestQualSP219ED84SendAlwaysAtEveryEnforcedEpoch(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true}
	load := func(t *testing.T, cleanup, optimize uint32) (*DRWAConfigurationCandidate, error) {
		paths, overlay := qualDRWALoadedFiles(t) // enforcement at 3; both fields shipped at 1
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    ESDTMetadataContinuousCleanupEnableEpoch = 1",
			fmt.Sprintf("\n    ESDTMetadataContinuousCleanupEnableEpoch = %d", cleanup))
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    OptimizeNFTStoreEnableEpoch = 1",
			fmt.Sprintf("\n    OptimizeNFTStoreEnableEpoch = %d", optimize))
		return LoadDRWAConfigurationCandidate(paths, overlay, support)
	}
	for _, c := range []struct{ cleanup, optimize uint32 }{
		{4, 1}, {7, 1}, {7, 3}, {7, 6}, // SaveToSystemAccountFlag on, SendAlwaysFlag off at an enforced epoch
	} {
		t.Run(fmt.Sprintf("refused: cleanup %d, optimize %d", c.cleanup, c.optimize), func(t *testing.T) {
			candidate, err := load(t, c.cleanup, c.optimize)
			require.ErrorContains(t, err, string(common.SendAlwaysFlag), "refused at admission, naming the flag")
			require.Nil(t, candidate)
		})
	}
	for _, c := range []struct {
		name              string
		cleanup, optimize uint32
	}{
		{"shipped", 1, 1},
		{"cleanup at the enforcement epoch", 3, 1},
		{"equal epochs after enforcement", 7, 7},
		{"optimize after cleanup", 7, 9},
	} {
		t.Run("admitted: "+c.name, func(t *testing.T) {
			candidate, err := load(t, c.cleanup, c.optimize)
			require.NoError(t, err)
			for _, epoch := range []uint32{3, 4, 6, 7, 8, 9, 10, 1 << 20} {
				require.NoError(t, candidate.CheckEnforcedBlock(epoch, 440), "epoch %d", epoch)
				// At every enforced epoch the hook's guard condition is false.
				saving := candidate.epochs.IsFlagEnabledInEpoch(common.SaveToSystemAccountFlag, epoch)
				sending := candidate.epochs.IsFlagEnabledInEpoch(common.SendAlwaysFlag, epoch)
				require.False(t, saving && !sending, "epoch %d: no window of the save without SendAlwaysFlag", epoch)
			}
			epochs, _ := candidate.ActivationInventory()
			require.Equal(t, c.cleanup, epochs["ESDTMetadataContinuousCleanupEnableEpoch"], "the loaded value is recorded")
			require.Equal(t, c.optimize, epochs["OptimizeNFTStoreEnableEpoch"], "the loaded value is recorded")
		})
	}
}
