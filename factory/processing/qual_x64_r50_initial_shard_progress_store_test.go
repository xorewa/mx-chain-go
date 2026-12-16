package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50InitialShardProgressRequiresNativeRetentionAndExactKeys(t *testing.T) {
	var absent *drwaFinalityEvidence
	require.ErrorIs(t, absent.WriteInitialShardHistoryCursor([]byte("cursor")), drwa.ErrFinalityImport)
	_, err := absent.ReadInitialShardHistoryCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, absent.WriteInitialShardPendingCarrier(nil, nil, nil), drwa.ErrFinalityImport)
	_, err = absent.ReadInitialShardPendingCarrier(nil, nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, absent.RemoveInitialShardPendingCarrier(nil, nil), drwa.ErrFinalityImport)

	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 8192, true)
	require.NoError(t, err)
	evidence := &drwaFinalityEvidence{hasher: hasher, retention: retention}
	identity, target := hasher.Compute("initial identity"), hasher.Compute("selected target")
	otherTarget := hasher.Compute("different selected target")
	carrier := hasher.Compute("canonical carried result")
	otherCarrier := hasher.Compute("another carried result")

	require.ErrorIs(t, evidence.WriteInitialShardHistoryCursor(nil), drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.WriteInitialShardHistoryCursor(bytes.Repeat([]byte{1}, retention.maxBytes+1)), drwa.ErrFinalityImport)
	_, err = evidence.ReadInitialShardHistoryCursor()
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	cursor := []byte("authenticated but non-authoritative progress")
	require.NoError(t, evidence.WriteInitialShardHistoryCursor(cursor))
	readCursor, err := evidence.ReadInitialShardHistoryCursor()
	require.NoError(t, err)
	require.Equal(t, cursor, readCursor)

	require.ErrorIs(t, evidence.WriteInitialShardPendingCarrier(identity[:len(identity)-1], target, carrier), drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.WriteInitialShardPendingCarrier(identity, target, carrier[:len(carrier)-1]), drwa.ErrFinalityImport)
	_, err = evidence.ReadInitialShardPendingCarrier(identity[:len(identity)-1], target)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.RemoveInitialShardPendingCarrier(identity, target[:len(target)-1]), drwa.ErrFinalityImport)
	_, err = evidence.ReadInitialShardPendingCarrier(identity, target)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)

	require.NoError(t, evidence.WriteInitialShardPendingCarrier(identity, target, carrier))
	require.NoError(t, evidence.WriteInitialShardPendingCarrier(identity, otherTarget, otherCarrier))
	readCarrier, err := evidence.ReadInitialShardPendingCarrier(identity, target)
	require.NoError(t, err)
	require.Equal(t, carrier, readCarrier)
	require.NoError(t, evidence.RemoveInitialShardPendingCarrier(identity, target))
	require.NoError(t, evidence.RemoveInitialShardPendingCarrier(identity, target), "an already removed carrier stays absent")
	_, err = evidence.ReadInitialShardPendingCarrier(identity, target)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	readCarrier, err = evidence.ReadInitialShardPendingCarrier(identity, otherTarget)
	require.NoError(t, err)
	require.Equal(t, otherCarrier, readCarrier, "removing one target cannot remove another")
	readCursor, err = evidence.ReadInitialShardHistoryCursor()
	require.NoError(t, err)
	require.Equal(t, cursor, readCursor, "pending-carrier writes cannot replace the cursor")

	originalStore := retention.store
	retention.store = &x64R50RemovalFault{Storer: originalStore, failure: storage.ErrKeyNotFound}
	require.NoError(t, evidence.RemoveInitialShardPendingCarrier(identity, target),
		"native retention may report an already absent key")
	failure := errors.New("native retention removal unavailable")
	retention.store = &x64R50RemovalFault{Storer: originalStore, failure: failure}
	require.ErrorIs(t, evidence.RemoveInitialShardPendingCarrier(identity, target), failure)
	retention.store = originalStore
}

type x64R50RemovalFault struct {
	storage.Storer
	failure error
}

func (s *x64R50RemovalFault) Remove([]byte) error { return s.failure }
