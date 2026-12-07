package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// These are detached metadata copies only, not a source of authority or
// permission to dismiss a native application.
func TestQualR22RetentionMetadataSnapshots(t *testing.T) {
	ref := RegistrationAckReferenceSnapshot{
		Consumer: []byte("consumer"), Token: []byte("token"), Effect: []byte("effect"), Outcome: []byte("outcome"),
		Leg: 1, Shard: 1,
	}
	dismissed := &RegistrationAckDismissedApplication{reference: ref, hash: []byte("local header")}
	observation, header := dismissed.Snapshot()
	require.Equal(t, ref, observation)
	require.Equal(t, dismissed.hash, header)
	for _, b := range [][]byte{observation.Consumer, observation.Token, observation.Effect, observation.Outcome, header} {
		b[0] = 'X'
	}
	again, againHeader := dismissed.Snapshot()
	require.Equal(t, ref, again)
	require.Equal(t, []byte("local header"), againHeader)
	none, noHash := (*RegistrationAckDismissedApplication)(nil).Snapshot()
	require.Equal(t, RegistrationAckReferenceSnapshot{}, none)
	require.Nil(t, noHash)

	// Completion metadata is also copied; this fixture never calls a release
	// owner and does not represent a real finalized completion.
	completed := &RegistrationAckCompletedReference{consumer: []byte("local consumer"), outcome: []byte("local outcome")}
	c, o := completed.Snapshot()
	c[0], o[0] = 'X', 'X'
	c, o = completed.Snapshot()
	require.Equal(t, []byte("local consumer"), c)
	require.Equal(t, []byte("local outcome"), o)
	c, o = (*RegistrationAckCompletedReference)(nil).Snapshot()
	require.Nil(t, c)
	require.Nil(t, o)

	anchor := &RegistrationAckAnchor{
		ref:     RegistrationAckAnchorSnapshot{Hash: []byte("anchor hash"), Root: []byte("anchor root"), Nonce: 7},
		records: []RegistrationAckRecordSnapshot{{Unit: dataRetriever.MetaBlockUnit, Hash: []byte("record hash"), Record: []byte("record bytes")}},
	}
	selected, records := anchor.Snapshot()
	require.Equal(t, anchor.ref, selected)
	require.Equal(t, anchor.records, records)
	for _, b := range [][]byte{selected.Hash, selected.Root, records[0].Hash, records[0].Record} {
		b[0] = 'X'
	}
	selected, records = anchor.Snapshot()
	require.Equal(t, []byte("anchor hash"), selected.Hash)
	require.Equal(t, []byte("anchor root"), selected.Root)
	require.Equal(t, []byte("record hash"), records[0].Hash)
	require.Equal(t, []byte("record bytes"), records[0].Record)
	empty, absent := (*RegistrationAckAnchor)(nil).Snapshot()
	require.Equal(t, RegistrationAckAnchorSnapshot{}, empty)
	require.Nil(t, absent)
}
