package core

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualF1PinnedSyntheticLifecycleInputs(t *testing.T) {
	paths, overlay := qualDRWALoadedFiles(t)
	main, err := common.LoadMainConfig(paths.MainConfig)
	require.NoError(t, err)
	epoch, err := common.LoadEpochConfig(paths.Epoch)
	require.NoError(t, err)
	round, err := common.LoadRoundConfig(paths.RoundActivation)
	require.NoError(t, err)
	economics, err := common.LoadEconomicsConfig(paths.Economics)
	require.NoError(t, err)
	ratings, err := common.LoadRatingsConfig(paths.Ratings)
	require.NoError(t, err)
	effective := &config.Configs{GeneralConfig: main, EpochConfig: epoch,
		RoundConfig: round, EconomicsConfig: economics, RatingsConfig: ratings}
	support := DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true}
	const epochInput = "DRWAEnforcementEnableEpoch = 3\n"
	const section = "[DRWASyntheticLifecycle]\n"
	const prices = "MaxCertificateValidityMilliseconds = 100\nIntentGas = 1\nAuthorityInstallationGas = 2\nAdmissionWithdrawalGas = 3\nIntentCancellationGas = 4\nProgrammeEnrolmentGas = 5\nIssuerAdmissionGas = 6\nActivationGas = 7\nPhaseAcknowledgementGas = 8\nActionTotalCapacity = 9\nActionOrdinaryCapacity = 4\nActionProtectedCapacity = 5\nPositiveAmountBytes = 32\nRetentionCanonicalPositions = 2\nRetentionCanonicalRecords = 24\nRetentionMeasuredBytes = 1000\nDirectHolderTransferGas = 19\n"
	const classified = "ClassifiedSyntheticQualification = true\n"
	load := func(t *testing.T, body string) (*DRWAConfigurationCandidate, error) {
		t.Helper()
		raw := []byte(epochInput + body)
		require.NoError(t, os.WriteFile(overlay, raw, 0600))
		return NewDRWAConfigurationCandidateFromPinnedOverlay(effective, overlay, sha256.Sum256(raw), int64(len(raw)), support)
	}
	invalid, err := load(t, section+"RequireC7Inception = true\n"+prices)
	require.Nil(t, invalid)
	require.ErrorContains(t, err, "C7 requires the pinned synthetic qualification profile")
	for _, body := range []string{"", section, section + prices} {
		candidate, err := load(t, body)
		require.NoError(t, err)
		inputs, ok := candidate.SyntheticLifecycleInputs()
		require.False(t, ok)
		require.Equal(t, DRWASyntheticLifecycleInputs{}, inputs)
	}
	candidate, err := load(t, section+classified+prices)
	require.NoError(t, err)
	want := DRWASyntheticLifecycleInputs{ClassifiedSyntheticQualification: true,
		MaxCertificateValidityMilliseconds: 100, PositiveAmountBytes: 32, DirectHolderTransferGas: 19, IntentGas: 1, AuthorityInstallationGas: 2,
		AdmissionWithdrawalGas: 3, IntentCancellationGas: 4, ProgrammeEnrolmentGas: 5, IssuerAdmissionGas: 6,
		ActivationGas: 7, PhaseAcknowledgementGas: 8, ActionTotalCapacity: 9, ActionOrdinaryCapacity: 4, ActionProtectedCapacity: 5, RetentionCanonicalPositions: 2, RetentionCanonicalRecords: 24, RetentionMeasuredBytes: 1000}
	got, ok := candidate.SyntheticLifecycleInputs()
	require.True(t, ok)
	require.Equal(t, want, got)
	got.IntentGas = 0
	got.PositiveAmountBytes = 0
	got.DirectHolderTransferGas = 0
	got, ok = candidate.SyntheticLifecycleInputs()
	require.True(t, ok)
	require.Equal(t, want, got)
	proposal, err := os.ReadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	actual, err := load(t, string(proposal))
	require.NoError(t, err)
	measured, ok := actual.SyntheticLifecycleInputs()
	require.True(t, ok)
	require.Equal(t, uint64(596000), measured.MaxCertificateValidityMilliseconds)
	require.Equal(t, uint64(994), measured.RetentionCanonicalPositions)
	require.Equal(t, uint64(11928), measured.RetentionCanonicalRecords)
	require.Equal(t, uint64(3820945), measured.RetentionMeasuredBytes)
	withoutAmount, err := load(t, section+classified)
	require.NoError(t, err)
	got, ok = withoutAmount.SyntheticLifecycleInputs()
	require.True(t, ok)
	require.Zero(t, got.PositiveAmountBytes)
	require.Zero(t, got.DirectHolderTransferGas)
	unpinned, err := NewDRWAConfigurationCandidate(effective, 3, support)
	require.NoError(t, err)
	_, ok = unpinned.SyntheticLifecycleInputs()
	require.False(t, ok)
	_, ok = (*DRWAConfigurationCandidate)(nil).SyntheticLifecycleInputs()
	require.False(t, ok)
	for _, invalid := range []string{"UnknownInput = 1\n", "ActivationGas = -1\n", "PositiveAmountBytes = -1\n", "PositiveAmountBytes = \"wrong\"\n", "ActivationGas = \"wrong\"\n"} {
		_, err := load(t, section+classified+invalid)
		require.Error(t, err)
	}
}
