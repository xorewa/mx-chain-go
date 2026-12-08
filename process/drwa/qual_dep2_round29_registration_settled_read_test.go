package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// TEST ONLY ordinary execution-result metadata in a local journal source.
// Missing or conflicting native result identity is unavailable, never a
// finalized registration or an authorization to release the held records.
func TestDep2Round29RegistrationSettledReadConflictingMetadata(t *testing.T) {
	n := newSP222Node(t, 0, true)
	root, beforeJournal := qualSP224State(t, n.store)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: bytes.Clone(n.tipHash), HeaderNonce: n.tip.GetNonce(),
		HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: bytes.Clone(root),
	}}
	raw, err := n.mar.Marshal(result)
	require.NoError(t, err)
	native := RegistrationAckRecordSnapshot{
		Unit: dataRetriever.ExecutionResultsUnit, Shard: 0, Epoch: n.tip.GetEpoch(),
		Hash: bytes.Clone(n.tipHash), Record: raw,
	}
	ref := RegistrationAckReferenceSnapshot{} // no registration application
	for _, tc := range []struct {
		name    string
		records func(RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot
	}{
		{"wrong shard", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r.Shard = 1
			return []RegistrationAckRecordSnapshot{r}
		}},
		{"wrong epoch", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r.Epoch++
			return []RegistrationAckRecordSnapshot{r}
		}},
		{"wrong header identity", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r.Hash = n.imp.args.Hasher.Compute("detached unrelated header")
			return []RegistrationAckRecordSnapshot{r}
		}},
		{"unreadable execution-result record", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r.Record = []byte{0xff}
			return []RegistrationAckRecordSnapshot{r}
		}},
		{"only unrelated native unit", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			r.Unit = dataRetriever.BlockHeaderUnit
			return []RegistrationAckRecordSnapshot{r}
		}},
		{"duplicate execution result", func(r RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
			return []RegistrationAckRecordSnapshot{r, r}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			journal := &registrationAckSourceObserver{}
			// Detached metadata from the test supplier. The observer is only
			// a reader under test, and no producer or release is installed.
			journal.selected = &RegistrationAckRetainedSelection{reference: ref, records: tc.records(native)}
			beforeRef, beforeRecords := journal.selected.Snapshot()
			c := &registrationAckShardApplication{owner: n.imp, retention: journal}
			got, err := c.readSettledApplication(ref)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Nil(t, got)
			require.Equal(t, 1, journal.recordReads)
			require.Zero(t, journal.releaseCalls)
			gotRef, gotRecords := journal.selected.Snapshot()
			require.Equal(t, beforeRef, gotRef)
			require.Equal(t, beforeRecords, gotRecords)
			after, j := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, beforeJournal, j)
		})
	}
}
