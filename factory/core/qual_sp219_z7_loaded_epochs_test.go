package core

import (
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// E05 applies at the first enforced coordinate and every later admitted
// coordinate. Bind production prerequisites to the actual loaded
// enforcement epoch, keeping the native Supernova tuple at its shipped
// earlier epoch, then check the native predicates and the candidate at
// the boundary, immediate successor, later epochs and the uint32 endpoint.
func TestQualSP219Z7LoadedPrerequisitesRemainEnabled(t *testing.T) {
	paths, overlay := qualDRWALoadedFiles(t)
	fields := []struct {
		field, old string
		flag       nativeCore.EnableEpochFlag
	}{
		{"DynamicESDTEnableEpoch", "1", common.DynamicESDTFlag},
		{"ESDTEnableEpoch", "1", common.ESDTFlag},
		{"NFTStopCreateEnableEpoch", "1", common.NFTStopCreateFlag},
		{"SetGuardianEnableEpoch", "1", common.SetGuardianFlag},
		{"EGLDInMultiTransferEnableEpoch", "1", common.EGLDInESDTMultiTransferFlag},
		{"SCProcessorV2EnableEpoch", "1", common.SCProcessorV2Flag},
		{"RelayedTransactionsV3EnableEpoch", "1", common.RelayedTransactionsV3Flag},
		{"RelayedTransactionsV3FixESDTTransferEnableEpoch", "1", common.RelayedTransactionsV3FixESDTTransferFlag},
		{"FixRelayedBaseCostEnableEpoch", "1", common.FixRelayedBaseCostFlag},
		{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", "1", common.FixRelayedMoveBalanceToNonPayableSCFlag},
		{"ManagedCryptoAPIsEnableEpoch", "1", common.ManagedCryptoAPIsFlag},
		{"ESDTMultiTransferEnableEpoch", "1", common.ESDTNFTImprovementV1Flag},
		{"KeepExecOrderOnCreatedSCRsEnableEpoch", "1", common.KeepExecOrderOnCreatedSCRsFlag},
	}
	for _, f := range fields {
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    "+f.field+" = "+f.old, "\n    "+f.field+" = 3")
	}
	qualDRWAReplaceLoaded(t, paths.Epoch, "\n    GlobalMintBurnDisableEpoch = 1", "\n    GlobalMintBurnDisableEpoch = 3")
	c, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	inventory, rounds := c.ActivationInventory()
	require.Equal(t, uint64(440), rounds["SupernovaEnableRound"])
	require.Equal(t, uint32(2), inventory["SupernovaEnableEpoch"])
	require.Equal(t, uint32(2), c.epochs.GetActivationEpoch(common.SupernovaFlag))
	for _, f := range fields {
		require.Equal(t, uint32(3), inventory[f.field], f.field)
		require.Equal(t, uint32(3), c.epochs.GetActivationEpoch(f.flag), f.field)
	}
	require.Equal(t, uint32(3), inventory["GlobalMintBurnDisableEpoch"])
	for _, epoch := range []uint32{3, 4, 7, 100, 1 << 20, ^uint32(0)} {
		require.NoError(t, c.CheckEnforcedBlock(epoch, 440), "epoch %d", epoch)
		require.True(t, c.epochs.IsFlagEnabledInEpoch(common.SupernovaFlag, epoch))
		for _, f := range fields {
			require.True(t, c.epochs.IsFlagEnabledInEpoch(f.flag, epoch), "%s epoch %d", f.field, epoch)
		}
		require.False(t, c.epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, epoch))
	}
}

// The retained production support uses V2 and direct registration. These
// optional native flag epochs are independently recorded even when they are
// later than the fixture's enforcement coordinate.
func TestQualSP219Z7LoadedOptionalNativeEpochs(t *testing.T) {
	paths, overlay := qualDRWALoadedFiles(t)
	qualDRWAReplaceLoaded(t, paths.Epoch, "\n    MetaESDTSetEnableEpoch = 1", "\n    MetaESDTSetEnableEpoch = 7")
	qualDRWAReplaceLoaded(t, paths.Epoch, "\n    BuiltInFunctionsEnableEpoch = 0", "\n    BuiltInFunctionsEnableEpoch = 7")
	c, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	inventory, _ := c.ActivationInventory()
	require.Equal(t, uint32(7), inventory["MetaESDTSetEnableEpoch"])
	require.Equal(t, uint32(7), inventory["BuiltInFunctionsEnableEpoch"])
	for _, e := range []uint32{3, 6, 7, 8, ^uint32(0)} {
		require.NoError(t, c.CheckEnforcedBlock(e, 440))
		require.True(t, c.epochs.IsFlagEnabledInEpoch(common.SCProcessorV2Flag, e))
		require.Equal(t, e >= 7, c.epochs.IsFlagEnabledInEpoch(common.MetaESDTSetFlag, e))
		require.Equal(t, e >= 7, c.epochs.IsFlagEnabledInEpoch(common.BuiltInFunctionsFlag, e))
	}
}
