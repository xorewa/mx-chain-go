package core

import (
	"fmt"
	"os"
	"strings"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Synthetic file-loader regression only. These are deliberately isolated
// copies of existing test inputs, not an accepted deployment package or its
// actual effective role configuration. E05 L603–608 and E.13.5 L10205.
func TestQualF1SP236ActivationLoaderRefusesEachE05Relation(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	boundaryFields := []struct {
		name   string
		flag   nativeCore.EnableEpochFlag
		active bool
	}{
		{"SupernovaEnableEpoch", common.SupernovaFlag, true},
		{"DynamicESDTEnableEpoch", common.DynamicESDTFlag, true},
		{"ESDTEnableEpoch", common.ESDTFlag, true},
		{"MetaESDTSetEnableEpoch", common.MetaESDTSetFlag, true},
		{"GlobalMintBurnDisableEpoch", common.GlobalMintBurnFlag, false},
		{"NFTStopCreateEnableEpoch", common.NFTStopCreateFlag, true},
	}
	cases := []struct {
		field string
		prior uint32
		want  string
	}{
		{"SupernovaEnableEpoch", 2, "DRWA prerequisite SupernovaFlag is inactive at epoch 3"},
		{"DynamicESDTEnableEpoch", 1, "DRWA requires DynamicESDTEnableEpoch (4) <= ESDTEnableEpoch (1)"},
		{"ESDTEnableEpoch", 1, "DRWA prerequisite ESDTFlag is inactive at epoch 3"},
		{"MetaESDTSetEnableEpoch", 1, "DRWA prerequisite MetaESDTSetFlag is inactive at epoch 3"},
		{"GlobalMintBurnDisableEpoch", 1, "DRWA requires GlobalMintBurnFlag=false at epoch 3"},
		{"NFTStopCreateEnableEpoch", 1, "DRWA prerequisite NFTStopCreateFlag is inactive at epoch 3"},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			paths, overlay := qualDRWALoadedFiles(t)
			files := []string{paths.MainConfig, paths.Epoch, paths.RoundActivation, paths.Economics, paths.Ratings, overlay}
			snapshot := func() map[string][]byte {
				t.Helper()
				out := make(map[string][]byte, len(files))
				for _, path := range files {
					b, err := os.ReadFile(path)
					require.NoError(t, err)
					out[path] = b
				}
				return out
			}
			control, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
			require.NoError(t, err)
			require.NotNil(t, control)
			wantEpochs, wantRounds := control.ActivationInventory()
			require.Equal(t, uint32(3), control.EnforcementEpoch())
			checkControl := func() {
				t.Helper()
				for _, epoch := range []uint32{3, 4, ^uint32(0)} {
					for _, round := range []uint64{440, 441, ^uint64(0)} {
						require.NoError(t, control.CheckEnforcedBlock(epoch, round))
						for _, field := range boundaryFields {
							require.LessOrEqual(t, wantEpochs[field.name], epoch, field.name)
							require.Equal(t, field.active, control.epochs.IsFlagEnabledInEpoch(field.flag, epoch), field.name)
						}
					}
				}
				epochs, rounds := control.ActivationInventory()
				require.Equal(t, wantEpochs, epochs)
				require.Equal(t, wantRounds, rounds)
			}
			checkControl()
			original := snapshot()

			qualDRWAReplaceLoaded(t, paths.Epoch, fmt.Sprintf("\n    %s = %d", tc.field, tc.prior), fmt.Sprintf("\n    %s = 4", tc.field))
			if tc.field == "SupernovaEnableEpoch" {
				// Keep the native cross-file tuple coherent so the refusal
				// below is the E05 relation, not an earlier tuple mismatch.
				replace := func(path, old, next string, count int) {
					t.Helper()
					raw, readErr := os.ReadFile(path)
					require.NoError(t, readErr)
					require.Equal(t, count, strings.Count(string(raw), old))
					require.NoError(t, os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), old, next)), 0600))
				}
				replace(paths.MainConfig, "EnableEpoch = 2,", "EnableEpoch = 4,", 5)
				replace(paths.MainConfig, "StartEpoch = 2,", "StartEpoch = 4,", 1)
				replace(paths.Economics, "EnableEpoch = 2,", "EnableEpoch = 4,", 1)
				replace(paths.Ratings, "EnableEpoch = 2\n", "EnableEpoch = 4\n", 2)
				require.NoError(t, os.WriteFile(overlay, []byte("DRWAEnforcementEnableEpoch = 4\n"), 0600))
				paired, pairedErr := LoadDRWAConfigurationCandidate(paths, overlay, support)
				require.NoError(t, pairedErr)
				require.NoError(t, paired.CheckEnforcedBlock(4, 440))
				require.True(t, paired.epochs.IsFlagEnabledInEpoch(common.SupernovaFlag, 4))
				require.NoError(t, os.WriteFile(overlay, original[overlay], 0600))
			}
			invalid := snapshot()
			// The unchanged ordinary native epoch loader still decodes the
			// ordinary input. Only DRWA's separate relationship refuses.
			ordinary, err := common.LoadEpochConfig(paths.Epoch)
			require.NoError(t, err)
			native, err := LoadDRWAEpochConfig(paths.Epoch)
			require.NoError(t, err)
			require.Equal(t, ordinary, native)
			require.Equal(t, invalid, snapshot())

			refused, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
			// These existing production refusals use fmt.Errorf without
			// an exported sentinel; pin the entire error, not a substring.
			require.EqualError(t, err, tc.want)
			require.Nil(t, refused)
			require.Equal(t, invalid, snapshot(), "all configuration bytes remain unchanged")
			checkControl()

			for _, path := range files {
				require.NoError(t, os.WriteFile(path, original[path], 0600))
			}
			restored, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
			require.NoError(t, err)
			require.NoError(t, restored.CheckEnforcedBlock(3, 440))
			require.Equal(t, original, snapshot())
			epochs, rounds := restored.ActivationInventory()
			require.Equal(t, wantEpochs, epochs)
			require.Equal(t, wantRounds, rounds)
		})
	}
}

// The paired schedule satisfies O51's ordering at both boundaries, isolating
// A604's separate requirement that DynamicESDTFlag already be active.
func TestQualF1SP236ActivationLoaderRefusesPairedLateDynamicESDT(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	paths, overlay := qualDRWALoadedFiles(t)
	files := []string{paths.MainConfig, paths.Epoch, paths.RoundActivation, paths.Economics, paths.Ratings, overlay}
	snapshot := func() map[string][]byte {
		t.Helper()
		out := make(map[string][]byte, len(files))
		for _, path := range files {
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			out[path] = raw
		}
		return out
	}
	fields := []string{"DynamicESDTEnableEpoch", "ESDTEnableEpoch"}
	for _, field := range fields {
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    "+field+" = 1", "\n    "+field+" = 3")
	}
	acceptedBytes := snapshot()
	control, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
	require.NoError(t, err)
	require.NotNil(t, control)
	require.Equal(t, uint32(3), control.EnforcementEpoch())
	require.NoError(t, control.CheckEnforcedBlock(3, 440))
	epochs, rounds := control.ActivationInventory()
	for _, field := range fields {
		require.Equal(t, uint32(3), epochs[field])
	}
	require.True(t, control.epochs.IsFlagEnabledInEpoch(common.DynamicESDTFlag, 3))
	require.True(t, control.epochs.IsFlagEnabledInEpoch(common.ESDTFlag, 3))
	require.Equal(t, acceptedBytes, snapshot())

	for _, field := range fields {
		qualDRWAReplaceLoaded(t, paths.Epoch, "\n    "+field+" = 3", "\n    "+field+" = 4")
	}
	lateBytes := snapshot()
	refused, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
	require.EqualError(t, err, "DRWA prerequisite DynamicEsdtFlag is inactive at epoch 3")
	require.Nil(t, refused)
	require.Equal(t, lateBytes, snapshot())
	gotEpochs, gotRounds := control.ActivationInventory()
	require.Equal(t, epochs, gotEpochs)
	require.Equal(t, rounds, gotRounds)
	require.NoError(t, control.CheckEnforcedBlock(3, 440))

	require.NoError(t, os.WriteFile(paths.Epoch, acceptedBytes[paths.Epoch], 0600))
	restored, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
	require.NoError(t, err)
	require.NotNil(t, restored)
	require.NoError(t, restored.CheckEnforcedBlock(3, 440))
	gotEpochs, gotRounds = restored.ActivationInventory()
	require.Equal(t, epochs, gotEpochs)
	require.Equal(t, rounds, gotRounds)
	require.Equal(t, acceptedBytes, snapshot())
}
