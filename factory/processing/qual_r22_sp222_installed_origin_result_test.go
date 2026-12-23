package processing

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// This is local native history DATA correspondence, not independent
// consensus authentication, a protected admission or a promotion certificate.
// Both native headers and the source result are written by the installed
// block processor of the shared positive ordinary execution fixture.
func TestQualR22SP222InstalledOriginResultCorrespondence(t *testing.T) {
	r22ClassifiedMetaCarryingResultPublication(t, false, false, r22PublicationSelectedHistory)
}

func r22InstalledOriginResultReadback(t *testing.T, c *qualF6Chain, source *drwaFinalityEvidence,
	origin *block.MetaBlockV3, originHash []byte, carrying *block.MetaBlockV3, carryingHash, expectedRoot, expectedResult []byte) {
	t.Helper()
	history := source.history
	require.NotNil(t, history)
	require.Equal(t, uint32(core.MetachainShardId), history.shard)
	require.NotEqual(t, originHash, carryingHash)
	encode := func(value interface{}) []byte {
		t.Helper()
		raw, err := source.marshaller.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	originRaw, carryingRaw := encode(origin), encode(carrying)
	wantWork := len(originRaw) + len(carryingRaw) + len(originHash) + len(carryingHash) + len(expectedResult)
	require.LessOrEqual(t, wantWork, history.maxBytes)
	user, peer := c.w.node.user, c.w.node.peer
	userRoot, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, expectedRoot, userRoot)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	userJournal, peerJournal := user.JournalLen(), peer.JournalLen()
	retained, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	retained = bytes.Clone(retained)

	type observation struct {
		Origin, Carrier, Result, Root []byte
		Consumed                      int
	}
	// Read either order from native persisted header/nonce indexes. The
	// result is taken from the decoded carrying header, not from the
	// producer object supplied by the test. The selected-origin reader
	// checks its complete bytes against the independent source writer.
	read := func(order [][]byte) observation {
		t.Helper()
		remaining := wantWork
		headers := make(map[string]data.HeaderHandler)
		for _, hash := range order {
			header, err := source.canonicalStoredHeader(history, hash, &remaining, selectedHistoryRefusal)
			require.NoError(t, err)
			headers[string(hash)] = header
		}
		s, h := headers[string(originHash)], headers[string(carryingHash)]
		require.NotNil(t, s)
		require.NotNil(t, h)
		require.Equal(t, originRaw, encode(s))
		require.Equal(t, carryingRaw, encode(h))
		require.Equal(t, originHash, h.GetPrevHash())
		require.NoError(t, history.validator.IsHeaderConstructionValid(h, s))
		results := h.GetExecutionResultsHandlers()
		require.Len(t, results, 1)
		require.Equal(t, expectedResult, encode(results[0]))
		require.Equal(t, len(expectedResult), remaining)
		gotRoot, err := source.selectedNativeOriginResultBudget(history, s, originHash, results[0], &remaining)
		require.NoError(t, err)
		require.Equal(t, expectedRoot, gotRoot)
		require.Zero(t, remaining)
		return observation{Origin: encode(s), Carrier: encode(h), Result: encode(results[0]), Root: gotRoot, Consumed: wantWork - remaining}
	}
	want := observation{Origin: originRaw, Carrier: carryingRaw, Result: expectedResult, Root: expectedRoot, Consumed: wantWork}
	require.Equal(t, want, read([][]byte{originHash, carryingHash}))
	require.Equal(t, want, read([][]byte{carryingHash, originHash}))

	// Join the same exact result to the local native executed predecessor.
	// This is selected local history data only: the fixture's starting
	// checkpoint is synthetic and no deployed genesis proof is inferred.
	selected, used, err := source.selectedNativeHistoryParent(history, drwa.NativeInitialPlaneBinding{
		Shard: core.MetachainShardId, Predecessor: originHash, Root: expectedRoot,
	})
	require.NoError(t, err)
	require.Equal(t, originRaw, encode(selected))
	require.Equal(t, len(expectedResult), used)
	got, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, userRoot, got)
	require.Equal(t, userJournal, user.JournalLen())
	got, err = peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, got)
	require.Equal(t, peerJournal, peer.JournalLen())
	after, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, retained, after)
}
