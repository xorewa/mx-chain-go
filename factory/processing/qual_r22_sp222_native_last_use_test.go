package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Reuse the actual classified block/header/result writer and installed
// retention owner. The independent observer is a labelled local consumer,
// not an admitted checkpoint or authenticated last-use supplier.
func TestQualR22SP222NativePublicationLastUse(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, true, false)
}

func r22RetainedPublicationLastUse(t *testing.T, c *qualF6Chain, source *drwaFinalityEvidence, origin *block.MetaBlockV3, hash, headerRaw, resultRaw []byte) {
	t.Helper()
	require.Equal(t, uint64(100), source.windowValidity)
	root, err := c.w.node.user.RootHash()
	require.NoError(t, err)
	journal := c.w.node.user.JournalLen()
	peerRoot, err := c.w.node.peer.RootHash()
	require.NoError(t, err)
	peerJournal := c.w.node.peer.JournalLen()
	assertState := func() {
		t.Helper()
		got, err := c.w.node.user.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
		require.Equal(t, journal, c.w.node.user.JournalLen())
		got, err = c.w.node.peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, peerRoot, got)
		require.Equal(t, peerJournal, c.w.node.peer.JournalLen())
	}
	records := []struct {
		unit dataRetriever.UnitType
		raw  []byte
	}{{dataRetriever.MetaBlockUnit, headerRaw}, {dataRetriever.ExecutionResultsUnit, resultRaw}}
	observer := source.hasher.Compute("R22 labelled local retained publication observer")
	for _, r := range records {
		got, err := source.retention.readWindow(r.unit, origin.Epoch, hash, source.windowConsumer(hash))
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
		require.NoError(t, source.RetainNativeRecord(r.unit, core.MetachainShardId, origin.Epoch, hash, got, observer))
	}

	// The settled-header inputs below are labelled local boundary fixtures.
	// No assertion of independently authenticated chain continuity is made.
	frontier := func(delta uint64) (*block.MetaBlockV3, []byte) {
		h := &block.MetaBlockV3{
			Nonce: origin.Nonce + 2, Round: origin.Round + 2, Epoch: origin.Epoch,
			TimestampMs: origin.TimestampMs + delta, ChainID: bytes.Clone(origin.ChainID),
			LastExecutionResult: &block.MetaExecutionResultInfo{},
		}
		return h, c.hashOf(h)
	}
	contents := func() []byte {
		t.Helper()
		raw, err := source.retention.store.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		return bytes.Clone(raw)
	}
	bothPinned := contents()
	// The production rolling-window release checks the settled frontier. A
	// call before expiry succeeds as a no-op rather than returning an error.
	edge, edgeHash := frontier(source.windowValidity)
	require.NoError(t, source.AdvanceNativeWindow(edge, edgeHash))
	require.Equal(t, bothPinned, contents())
	for _, r := range records {
		got, err := qualReadNativeWindowRecord(t, source, r.unit, origin, hash, edge, edgeHash)
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
	}
	assertState()

	expired, expiredHash := frontier(source.windowValidity + 1)
	require.NoError(t, source.AdvanceNativeWindow(expired, expiredHash))
	for _, r := range records {
		got, err := qualReadNativeWindowRecord(t, source, r.unit, origin, hash, expired, expiredHash)
		require.ErrorIs(t, err, drwa.ErrRetainedMetaOutsideWindow)
		require.Nil(t, got)
	}
	// The still-pending observer outlives the rolling window. Re-decode from
	// persisted journal bytes, not an in-memory reference list.
	pins, err := newDRWAFinalityEvidenceRetention(source.retention.store, source.retention.hashBytes, source.retention.maxEntries, source.retention.maxBytes, false)
	require.NoError(t, err)
	for _, r := range records {
		got, err := pins.readWindow(r.unit, origin.Epoch, hash, observer)
		require.NoError(t, err)
		require.Equal(t, r.raw, got)
	}
	afterWindow := contents()
	got, err := source.RetainedMetaHeader(hash)
	require.NoError(t, err)
	require.Equal(t, headerRaw, got)
	got, err = source.ExecutionResult(hash, origin.Epoch)
	require.NoError(t, err)
	require.Equal(t, resultRaw, got)
	require.Equal(t, afterWindow, contents(), "native reads must not implicitly release the observer")
	assertState()

	// The labelled local observer has now consumed both exact writer
	// records. Supply its last-use notification through the existing owner.
	for _, r := range records {
		require.NoError(t, source.ReleaseNativeRecord(r.unit, hash, observer))
		_, err = source.retention.read(r.unit, origin.Epoch, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
	}
	pins, err = newDRWAFinalityEvidenceRetention(source.retention.store, source.retention.hashBytes, source.retention.maxEntries, source.retention.maxBytes, false)
	require.NoError(t, err)
	for _, r := range records {
		_, err = pins.read(r.unit, origin.Epoch, hash)
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
	}
	// Last-use releases retention only, never the ordinary native writer.
	stored, err := source.storage.Get(dataRetriever.MetaBlockUnit, hash)
	require.NoError(t, err)
	require.Equal(t, headerRaw, stored)
	storer, err := source.storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	stored, err = storer.GetFromEpoch(hash, origin.Epoch)
	require.NoError(t, err)
	require.Equal(t, resultRaw, stored)
	assertState()
}
