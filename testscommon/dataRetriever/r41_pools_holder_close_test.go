package dataRetriever

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestQualR41PoolsHolderClosesBothTimeCaches(t *testing.T) {
	closeErr := errors.New("fixture peer cache close failed")
	directErr := errors.New("fixture direct cache close failed")
	for _, tc := range []struct{ peerError, directError, want error }{
		{nil, nil, nil}, {closeErr, nil, closeErr}, {nil, directErr, directErr}, {closeErr, directErr, directErr},
	} {
		peerClosed, directClosed := 0, 0
		holder := &PoolsHolderMock{
			peerAuthentications: &cache.CacherStub{CloseCalled: func() error {
				peerClosed++
				return tc.peerError
			}},
			directSentTransactions: &cache.CacherStub{CloseCalled: func() error {
				directClosed++
				return tc.directError
			}},
		}
		require.ErrorIs(t, holder.Close(), tc.want)
		require.Equal(t, 1, peerClosed)
		require.Equal(t, 1, directClosed, "closing a fixture must stop both time-cache workers")
	}
}
