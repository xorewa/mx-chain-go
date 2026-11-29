package core

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// AR-26 names "the exact DynamicESDTFlag conditions". On a DRWA deployment
// there is one: the flag is ON in every enforced epoch. A configuration whose
// dynamic-token flag is not yet active at the DRWA enforcement epoch (3 in
// the fixtures) is refused at admission, although the order
// DynamicESDTEnableEpoch <= ESDTEnableEpoch (owner decision 51) holds; and an
// admitted candidate has the flag active at the enforcement epoch and at
// every later one, where each enforced block is checked again. So the state
// "no type leg, the native type function not active on a shard" — which the
// bootstrap readiness code admits by its own text — is not a state of a node
// that enforces DRWA.
func TestQualSP238DRWAIsNeverEnforcedWithTheDynamicTokenFlagOff(t *testing.T) {
	for _, late := range []uint32{4, 5, 100} {
		paths, overlay := qualDRWALoadedFiles(t)
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    DynamicESDTEnableEpoch = 1", fmt.Sprintf("\n    DynamicESDTEnableEpoch = %d", late))
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    ESDTEnableEpoch = 1", fmt.Sprintf("\n    ESDTEnableEpoch = %d", late))
		candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
		require.Error(t, err, "dynamic flag from epoch %d", late)
		require.Contains(t, err.Error(), "is inactive at epoch 3", "refused because a prerequisite is inactive at the enforcement epoch")
		require.Nil(t, candidate)
	}
	// The admitted fixture: the flag is active at the enforcement epoch and
	// at every later epoch an enforced block can have.
	paths, overlay := qualDRWALoadedFiles(t)
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	require.LessOrEqual(t, candidate.epochs.GetActivationEpoch(common.DynamicESDTFlag), uint32(3))
	for _, epoch := range []uint32{3, 4, 50, 1 << 20} {
		require.True(t, candidate.epochs.IsFlagEnabledInEpoch(common.DynamicESDTFlag, epoch), "epoch %d", epoch)
	}
	require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
	// Before the enforcement epoch DRWA is not enforced at all.
	require.Error(t, candidate.CheckEnforcedBlock(2, 440))
}
