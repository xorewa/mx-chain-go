package core

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Verify just the admission coordinate predicate, not transaction processing.
// Boundary coordinates are read from the actual pinned fixture.
func TestQualF2D88AdmissionCoordinateBoundaries(t *testing.T) {
	cfgs, _, overlay := qualDRWAEffectiveConfigs(t)
	first, err := loadDRWAEnforcementEpoch(overlay)
	require.NoError(t, err)
	candidate, err := NewDRWAConfigurationCandidate(cfgs, first, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	require.True(t, candidate.epochs.IsFlagDefined(common.SupernovaFlag))
	supernovaEpoch := candidate.epochs.GetActivationEpoch(common.SupernovaFlag)
	supernovaRound := candidate.rounds.GetActivationRound(common.SupernovaRoundFlag)
	require.Greater(t, first, uint32(0))
	require.Greater(t, supernovaEpoch, uint32(0))
	require.Greater(t, supernovaRound, uint64(0))
	require.GreaterOrEqual(t, first, supernovaEpoch)
	for _, tc := range []struct {
		name    string
		epoch   uint32
		round   uint64
		enabled bool
	}{
		{"before native epoch", supernovaEpoch - 1, supernovaRound, false},
		{"before enforcement", first - 1, supernovaRound, false},
		{"before native round", first, supernovaRound - 1, false},
		{"first joint coordinate", first, supernovaRound, true},
		{"next epoch", first + 1, supernovaRound, true},
		{"next round", first, supernovaRound + 1, true},
		{"representation maximum", math.MaxUint32, math.MaxUint64, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.enabled, candidate.Enabled(tc.epoch, tc.round))
			if tc.enabled {
				require.NoError(t, candidate.CheckEnforcedBlock(tc.epoch, tc.round))
			} else {
				require.Error(t, candidate.CheckEnforcedBlock(tc.epoch, tc.round))
			}
		})
	}
}

// Exercise constructor admission with independently varied enforcement
// declarations; the fixture's other admitted native inputs stay unchanged.
func TestQualF2D88EnforcementDeclarationBoundaries(t *testing.T) {
	cfgs, _, overlay := qualDRWAEffectiveConfigs(t)
	first, err := loadDRWAEnforcementEpoch(overlay)
	require.NoError(t, err)
	support := DRWAConfigurationSupport{RelayedV3: true}
	loaded, err := NewDRWAConfigurationCandidate(cfgs, first, support)
	require.NoError(t, err)
	native := loaded.epochs.GetActivationEpoch(common.SupernovaFlag)
	round := loaded.rounds.GetActivationRound(common.SupernovaRoundFlag)
	require.Greater(t, native, uint32(0))
	require.Less(t, first, uint32(math.MaxUint32))

	for _, tc := range []struct {
		name        string
		enforcement uint32
		accepted    bool
	}{
		{"before native boundary", native - 1, false},
		{"native boundary", native, true},
		{"fixture boundary", first, true},
		{"after fixture boundary", first + 1, true},
		{"epoch representation maximum", math.MaxUint32, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configs, _, _ := qualDRWAEffectiveConfigs(t)
			candidate, err := NewDRWAConfigurationCandidate(configs, tc.enforcement, support)
			if !tc.accepted {
				require.Error(t, err)
				require.Nil(t, candidate)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.enforcement, candidate.EnforcementEpoch())
			require.NoError(t, candidate.CheckEnforcedBlock(tc.enforcement, round))
		})
	}
}
