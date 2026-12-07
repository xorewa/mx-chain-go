package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// A newly provisioned real journal remains empty across an observation with
// no native selection and a dismissal with no application, including restart.
func TestQualR50RegistrationJournalEmptyLifecycle(t *testing.T) {
	var unbound *drwaFinalityEvidence
	require.ErrorIs(t, unbound.RetainRegistrationAck(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, unbound.DismissRegistrationAckApplication(nil), drwa.ErrFinalityImport)

	dir := t.TempDir()
	hash := blake2b.NewBlake2b()
	for _, create := range []bool{true, false} {
		chain := dataRetriever.NewChainStorer()
		pins, err := openDRWAFinalityEvidenceRetention(chain, dir, qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), create)
		require.NoError(t, err)
		owner := &drwaFinalityEvidence{retention: pins, hasher: hash}
		refs, err := owner.RegistrationAckReferences()
		require.NoError(t, err)
		require.Empty(t, refs)
		require.ErrorIs(t, owner.RetainRegistrationAck(nil), drwa.ErrFinalityImport)
		require.ErrorIs(t, owner.DismissRegistrationAckApplication(nil), drwa.ErrFinalityImport)
		refs, err = owner.RegistrationAckReferences()
		require.NoError(t, err)
		require.Empty(t, refs)
		require.Empty(t, pins.entries)
		require.NoError(t, chain.CloseAll())
	}
}
