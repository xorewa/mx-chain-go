package transactionAPI

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualSP280NativeReadOnlyRecoveryIdentity(t *testing.T) {
	const epoch = uint32(7)
	unit := dataRetriever.UnsignedTransactionUnit
	dir := t.TempDir()
	mar, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	scr := &smartContractResult.SmartContractResult{Value: big.NewInt(7), SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), OriginalTxHash: h.Compute("ordinary original")}
	raw, err := mar.Marshal(scr)
	require.NoError(t, err)
	key := h.Compute(string(raw))
	storer := qualNativeResultSourceStorer(t, dir, unit, epoch)
	t.Cleanup(func() { require.NoError(t, storer.Close()) })
	require.NoError(t, storer.PutInEpoch(key, raw, epoch))
	unavailable := errors.New("ordinary storage temporarily unavailable")
	var storeErr, readErr error
	reads := 0
	args := createMockArgAPITransactionProcessor()
	args.Marshalizer = mar
	args.StorageService = &storageStubs.ChainStorerStub{GetStorerCalled: func(u dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, unit, u)
		return &storageStubs.StorerStub{GetFromEpochCalled: func(k []byte, e uint32) ([]byte, error) {
			reads++
			require.Equal(t, key, k)
			require.Equal(t, epoch, e)
			if readErr != nil {
				return nil, readErr
			}
			return storer.GetFromEpoch(k, e)
		}}, storeErr
	}}
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	owner := proc.transactionResultsProcessor
	intact := func() {
		t.Helper()
		stored, e := storer.GetFromEpoch(key, epoch)
		require.NoError(t, e)
		require.Equal(t, raw, stored)
	}
	control := func() {
		t.Helper()
		loc, got, e := owner.readNativeResultAt(unit, key, epoch)
		require.NoError(t, e)
		require.Equal(t, nativeResultReadLocation{unit: unit, epoch: epoch, lookupKey: key}, loc)
		require.Equal(t, raw, got)
		intact()
	}
	refuse := func() {
		t.Helper()
		loc, got, e := owner.readNativeResultAt(unit, key, epoch)
		require.ErrorIs(t, e, unavailable)
		require.Equal(t, nativeResultReadLocation{}, loc)
		require.Nil(t, got)
		intact()
	}
	control()
	storeErr = unavailable
	before := reads
	refuse()
	require.Equal(t, before, reads)
	storeErr = nil
	control()
	readErr = unavailable
	refuse()
	readErr = nil
	control()
	require.NoError(t, storer.Close())
	storer = qualNativeResultSourceStorer(t, dir, unit, epoch)
	control()
}
