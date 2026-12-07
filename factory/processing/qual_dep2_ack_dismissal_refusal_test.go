package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Without a native dismissal object the storage owner must not release
// any ordinary or registration reference. No dismissal proof is supplied.
func TestDep2RegistrationAckDismissalUnavailable(t *testing.T) {
	h := blake2b.NewBlake2b()
	chain := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	pins, err := openDRWAFinalityEvidenceRetention(chain, t.TempDir(), qualEvidenceDBConfig(), h.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{retention: pins}
	payload := []byte("ordinary retention test data")
	key := h.Compute(string(payload))
	consumer := h.Compute("ordinary retention test consumer")
	require.NoError(t, pins.retain(dataRetriever.BlockHeaderUnit, 0, key, payload, consumer))
	require.ErrorIs(t, (*drwaFinalityEvidence)(nil).DismissRegistrationAckApplication(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, (&drwaFinalityEvidence{}).DismissRegistrationAckApplication(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, source.DismissRegistrationAckApplication(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, source.DismissRegistrationAckApplication(&drwa.RegistrationAckDismissedApplication{}), drwa.ErrFinalityImport)
	observed, err := pins.registrationAckReferences()
	require.NoError(t, err)
	require.Empty(t, observed)
	actual, err := pins.read(dataRetriever.BlockHeaderUnit, 0, key)
	require.NoError(t, err)
	require.Equal(t, payload, actual)
	require.NoError(t, pins.release(dataRetriever.BlockHeaderUnit, key, consumer))
}
