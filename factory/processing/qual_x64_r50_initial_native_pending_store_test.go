package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50InitialNativePendingStoreRefusesMalformedCarrierAndPreservesOtherTargets(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 8192, true)
	require.NoError(t, err)
	evidence := &drwaFinalityEvidence{hasher: hasher, retention: retention}
	cursor := &initialNativeHistoryCursor{Binding: hasher.Compute("selection")}
	target := hasher.Compute("target")
	other := hasher.Compute("other target")
	carrier := hasher.Compute("carrier")
	key := initialNativePendingKey(cursor, target)

	noStore := &drwaFinalityEvidence{hasher: hasher}
	require.ErrorIs(t, noStore.writeInitialNativePending(cursor, target, carrier), drwa.ErrFinalityImport)
	result, err := noStore.readInitialNativePending(cursor, target)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, result)
	require.ErrorIs(t, noStore.removeInitialNativePending(cursor, target), drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.writeInitialNativePending(cursor, target[:len(target)-1], carrier), drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.writeInitialNativePending(cursor, target, carrier[:len(carrier)-1]), drwa.ErrFinalityImport)

	result, err = evidence.readInitialNativePending(cursor, target)
	require.NoError(t, err)
	require.Nil(t, result, "absence is not an authenticated carried result")
	require.NoError(t, evidence.writeInitialNativePending(cursor, target, carrier))
	require.NoError(t, evidence.writeInitialNativePending(cursor, other, hasher.Compute("other carrier")))
	raw, err := retention.store.Get(key)
	require.NoError(t, err)
	require.Equal(t, carrier, raw)
	require.NoError(t, retention.store.Put(key, bytes.Repeat([]byte{7}, hasher.Size()-1)))
	result, err = evidence.readInitialNativePending(cursor, target)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, result, "a short carrier hash cannot identify a native result")
	require.NoError(t, retention.store.Put(key, carrier))
	evidence.history = &nativeAcceptedHistory{shard: 0, maxBytes: 8192}
	reads := 0
	evidence.storage = &storageMock.ChainStorerStub{GetCalled: func(unit dataRetriever.UnitType, hash []byte) ([]byte, error) {
		reads++
		require.Equal(t, dataRetriever.GetHeadersDataUnit(0), unit)
		require.Equal(t, carrier, hash)
		return nil, storage.ErrKeyNotFound
	}}
	result, err = evidence.readInitialNativePending(cursor, target)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, result, "the pending pointer cannot replace a missing canonical native header")
	require.Equal(t, 1, reads)
	require.NoError(t, evidence.removeInitialNativePending(cursor, target))
	require.NoError(t, evidence.removeInitialNativePending(cursor, target), "an absent key is already removed")
	_, err = retention.store.Get(key)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	otherRaw, err := retention.store.Get(initialNativePendingKey(cursor, other))
	require.NoError(t, err)
	require.Equal(t, hasher.Compute("other carrier"), otherRaw)

	failure := errors.New("native pending store unavailable")
	original := retention.store
	retention.store = &x64R50PendingStoreFault{Storer: original, failure: failure}
	require.ErrorIs(t, evidence.writeInitialNativePending(cursor, target, carrier), failure)
	result, err = evidence.readInitialNativePending(cursor, target)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, result)
	require.ErrorIs(t, evidence.removeInitialNativePending(cursor, target), failure)
}

type x64R50PendingStoreFault struct {
	storage.Storer
	failure error
}

func (s *x64R50PendingStoreFault) Put([]byte, []byte) error   { return s.failure }
func (s *x64R50PendingStoreFault) Get([]byte) ([]byte, error) { return nil, s.failure }
func (s *x64R50PendingStoreFault) Remove([]byte) error        { return s.failure }
