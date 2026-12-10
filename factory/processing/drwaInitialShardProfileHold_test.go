package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Exercise the actual classified factory owner. The existing construction
// fixture (entry 253) has no authenticated selected metachain history for
// this shard. Neither installing the owner nor supplying coordinates lifts
// that hold.
func TestR17InitialShardFactoryHistoryUnavailable(t *testing.T) {
	const shard = uint32(1)
	pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, shard)
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
	require.NoError(t, err)
	source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
	require.Same(t, source, pcf.drwaInitialProfileConstruction.source.Load())
	require.NotNil(t, source.initialActiveProfile)
	require.NotNil(t, source.history)
	require.Nil(t, source.initialMetaHistoryData)
	for _, tc := range []struct {
		name    string
		binding drwa.NativeInitialPlaneBinding
	}{
		{"unavailable", drwa.NativeInitialPlaneBinding{Shard: shard}},
		{"stale", drwa.NativeInitialPlaneBinding{Shard: shard, Executing: []byte("stale test-only selection")}},
		{"foreign", drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := accounts.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := accounts.JournalLen()
			err = source.VerifyNativeInitialPlaneHistory(tc.binding)
			require.ErrorIs(t, err, drwa.ErrInitialShardCanonicalHistoryUnavailable)
			require.Equal(t, drwa.ErrInitialShardCanonicalHistoryUnavailable, err)
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, accounts.JournalLen())
		})
	}
}
