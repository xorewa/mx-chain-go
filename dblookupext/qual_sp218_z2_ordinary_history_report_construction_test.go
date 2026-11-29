package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinaryHistoryReportConstructor(t *testing.T) {
	args := createMockHistoryRepoArgs(0)
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	require.NotNil(t, repo)
	require.True(t, repo.IsEnabled())
	require.False(t, repo.IsInterfaceNil())
	require.Same(t, args.Marshalizer, repo.epochByHashIndex.marshalizer)
	require.Same(t, args.EpochByHashStorer, repo.epochByHashIndex.storer)
	require.Same(t, args.Marshalizer, repo.eventsHashesByTxHashIndex.marshalizer)
	require.Same(t, args.EventsHashesByTxHashStorer, repo.eventsHashesByTxHashIndex.storer)

	// A history-report component cannot be configured without its supply reporter.
	args.ESDTSuppliesHandler = nil
	repo, err = NewHistoryRepository(args)
	require.ErrorIs(t, err, errNilESDTSuppliesHandler)
	require.Nil(t, repo)
}
