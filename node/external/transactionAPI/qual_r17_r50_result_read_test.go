package transactionAPI

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// Detached ordinary result storage; no protected receipt or finality
// evidence is asserted. A storage outage has no source observation, and
// a recovered native reader retains the exact epoch and lookup coordinate.
func TestQualR17R50OrdinaryResultStoreAvailabilityAndReadback(t *testing.T) {
	unit := dataRetriever.UnsignedTransactionUnit
	const epoch = uint32(12)
	key := []byte("ordinary result lookup")
	wantKey := bytes.Clone(key)
	payload := []byte("ordinary stored bytes")
	unavailableUnit := errors.New("test store unavailable")
	unavailableRead := errors.New("test read unavailable")
	phase := 0
	storerCalls, readCalls := 0, 0
	owner := &apiTransactionResultsProcessor{
		storageService: &storageStubs.ChainStorerStub{
			GetStorerCalled: func(got dataRetriever.UnitType) (storage.Storer, error) {
				storerCalls++
				require.Equal(t, unit, got)
				if phase == 0 {
					return nil, unavailableUnit
				}
				return &storageStubs.StorerStub{
					GetFromEpochCalled: func(gotKey []byte, gotEpoch uint32) ([]byte, error) {
						readCalls++
						require.Equal(t, wantKey, gotKey)
						require.Equal(t, epoch, gotEpoch)
						if phase == 1 {
							return nil, unavailableRead
						}
						return bytes.Clone(payload), nil
					},
				}, nil
			},
		},
	}
	for _, e := range []error{unavailableUnit, unavailableRead} {
		location, raw, err := owner.readNativeResultAt(unit, key, epoch)
		require.ErrorIs(t, err, e)
		require.Equal(t, nativeResultReadLocation{}, location)
		require.Nil(t, raw)
		phase++
	}
	location, raw, err := owner.readNativeResultAt(unit, key, epoch)
	require.NoError(t, err)
	require.Equal(t, nativeResultReadLocation{unit: unit, epoch: epoch, lookupKey: wantKey}, location)
	require.Equal(t, payload, raw)
	require.Equal(t, 3, storerCalls)
	require.Equal(t, 2, readCalls)
	// No alias with caller input. Reads do not fall back to another epoch.
	key[0] ^= 1
	require.Equal(t, wantKey, location.lookupKey)
}
