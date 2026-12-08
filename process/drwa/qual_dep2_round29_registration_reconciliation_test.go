package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// TEST ONLY detached journal metadata and an ordinary local execution
// result. The metadata has no applied LEG, so it cannot be settled or
// dismissed. A failure of the journal or an inconsistent observation
// must preserve every retained byte, even on repeated reconciliation.
func TestDep2Round29RegistrationReconciliationRejectsUnboundResult(t *testing.T) {
	n := newSP222Node(t, 0, true)
	root, journalBefore := qualSP224State(t, n.store)
	h := &block.HeaderV3{ShardID: 0, Epoch: 3, Nonce: 11, Round: 21,
		ChainID: []byte("unit-chain"), LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := n.mar.Marshal(h)
	require.NoError(t, err)
	hash := n.hash(h)
	ref := RegistrationAckReferenceSnapshot{Shard: 0}
	record := RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit,
		Shard: 0, Epoch: h.Epoch, Hash: hash, Record: raw}
	makeResult := func() *block.ExecutionResult {
		return &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bytes.Clone(hash), HeaderNonce: h.Nonce, HeaderRound: h.Round,
			HeaderEpoch: h.Epoch, RootHash: bytes.Clone(root),
		}}
	}
	offline := errors.New("test-only retained store unavailable")
	for _, tc := range []struct {
		name         string
		changeRef    func(*RegistrationAckReferenceSnapshot)
		changeRecord func(*RegistrationAckRecordSnapshot)
		changeResult func(*block.ExecutionResult)
		noResult     bool
		readErr      error
		wantErr      error
		wantReads    int
	}{
		{name: "wrong owner", changeRef: func(r *RegistrationAckReferenceSnapshot) { r.Shard = 1 }, wantErr: ErrRegistrationAckUnavailable},
		{name: "retained store unavailable", readErr: offline, wantErr: offline, wantReads: 1},
		{name: "missing result", noResult: true, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "unrelated origin leaves hold pending", changeResult: func(r *block.ExecutionResult) {
			r.BaseExecutionResult.HeaderHash = n.imp.args.Hasher.Compute("unrelated ordinary result")
		}, wantReads: 1},
		{name: "wrong nonce", changeResult: func(r *block.ExecutionResult) { r.BaseExecutionResult.HeaderNonce++ }, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "wrong round", changeResult: func(r *block.ExecutionResult) { r.BaseExecutionResult.HeaderRound++ }, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "wrong epoch", changeResult: func(r *block.ExecutionResult) { r.BaseExecutionResult.HeaderEpoch++ }, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "unreadable original", changeRecord: func(r *RegistrationAckRecordSnapshot) { r.Record = []byte{0xff} }, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "origin is not the retained header", changeRecord: func(r *RegistrationAckRecordSnapshot) {
			r.Record = bytes.Clone(r.Record)
			r.Record = append(r.Record, 0x78, 0x00)
		}, wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
		{name: "matching origin without retained root", wantErr: ErrRegistrationAckUnavailable, wantReads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec, result := ref, record, makeResult()
			if tc.changeRef != nil {
				tc.changeRef(&r)
			}
			if tc.changeRecord != nil {
				tc.changeRecord(&rec)
			}
			if tc.changeResult != nil {
				tc.changeResult(result)
			}
			var observed data.BaseExecutionResultHandler = result
			if tc.noResult {
				observed = nil
			}
			retention := &registrationAckSourceObserver{recordsErr: tc.readErr}
			retention.refs = []RegistrationAckReferenceSnapshot{r}
			retention.selected = &RegistrationAckRetainedSelection{reference: r, records: []RegistrationAckRecordSnapshot{rec}}
			beforeRef, beforeRecords := retention.selected.Snapshot()
			// Test supplier permits local read of detached metadata, not
			// live authority or a successful protected state transition.
			c := &registrationAckShardApplication{owner: n.imp, retention: retention, authorize: func() error { return nil }}
			currentReads := 0
			for _, settled := range []bool{true, false} {
				err := c.reconcileWithCurrent([]data.BaseExecutionResultHandler{observed}, settled, func() error { currentReads++; return nil })
				if tc.wantErr == nil {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, tc.wantErr)
				}
				afterRef, afterRecords := retention.selected.Snapshot()
				require.Equal(t, beforeRef, afterRef)
				require.Equal(t, beforeRecords, afterRecords)
				require.Equal(t, []RegistrationAckReferenceSnapshot{r}, retention.refs)
				require.Zero(t, retention.releaseCalls)
				require.Zero(t, currentReads)
				after, j := qualSP224State(t, n.store)
				require.Equal(t, root, after)
				require.Equal(t, journalBefore, j)
			}
			require.Equal(t, 2*tc.wantReads, retention.recordReads)
		})
	}
}
