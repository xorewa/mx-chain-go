package processing

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// R57's measured 600-ms all-canonical specimen is replayed through the
// current native-window store, with its four raw-byte subtotals unchanged.
// It deliberately uses a superset of any one role's native writer stream.
func TestQualX76EXT3R2NativeWindowAllRoleCapacityAndColdReopen(t *testing.T) {
	const positions = 994
	const groups = 4 * positions
	const bytesSelected = 8 * 1024 * 1024
	const entriesSelected = 32768
	const wantedBytes = 3916360
	path := filepath.Join(t.TempDir(), "DRWANativeCertificateHistory")
	limits := nativeWindowLimits{bytes: bytesSelected, entries: entriesSelected}
	window, err := openNativeWindowStore(path, 32, limits, 1, true, nil)
	require.NoError(t, err)
	length := func(total, count, index int) int {
		if index < total%count {
			return total/count + 1
		}
		return total / count
	}
	for i := 0; i < groups; i++ {
		shard := core.MetachainShardId
		headerTotal, headerCount := 622244, positions
		if i >= positions {
			shard = uint32((i - positions) / positions)
			headerTotal, headerCount = 1616244, 3*positions
		}
		at := i
		if shard != core.MetachainShardId {
			at -= positions
		}
		var hash [32]byte
		binary.BigEndian.PutUint64(hash[24:], uint64(i+1))
		origin := nativeWindowOrigin{time: uint64(1000 + (i%positions)*600), epoch: 2, shard: shard}
		header := bytes.Repeat([]byte{'H'}, length(headerTotal, headerCount, at))
		proof := bytes.Repeat([]byte{'P'}, length(387660, groups, i))
		result := bytes.Repeat([]byte{'R'}, length(705740, groups, i))
		require.NoError(t, window.retain(hash[:], origin, header, windowHeaderUnit(shard), header))
		require.NoError(t, window.retain(hash[:], origin, header, dataRetriever.ProofsUnit, proof))
		require.NoError(t, window.retain(hash[:], origin, header, dataRetriever.ExecutionResultsUnit, result))
	}
	require.Equal(t, groups*3, window.entries)
	require.Equal(t, wantedBytes, window.usedBytes)
	t.Logf("R2 native-window specimen: %d entries, %d live encoded bytes", window.entries, window.usedBytes)
	require.NoError(t, window.Close())

	// Persisted and cold reopen use the exact same live occupancy. Duplicates
	// under original identity add no charge, even across a stop/start boundary.
	for restart := 0; restart < 2; restart++ {
		window, err = openNativeWindowStore(path, 32, limits, 1, false, nil)
		require.NoError(t, err)
		require.Equal(t, groups*3, window.entries)
		require.Equal(t, wantedBytes, window.usedBytes)
		var hash [32]byte
		binary.BigEndian.PutUint64(hash[24:], 1)
		origin := nativeWindowOrigin{time: 1000, epoch: 2, shard: core.MetachainShardId}
		header := bytes.Repeat([]byte{'H'}, length(622244, positions, 0))
		require.NoError(t, window.retain(hash[:], origin, header, dataRetriever.MetaBlockUnit, header))
		require.Equal(t, wantedBytes, window.usedBytes)
		require.NoError(t, window.Close())
	}
	_, err = openNativeWindowStore(path, 32, nativeWindowLimits{bytes: wantedBytes - 1, entries: entriesSelected}, 1, false, nil)
	require.ErrorIs(t, err, errNativeWindowCapacity)
}
