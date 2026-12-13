package processing

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestQualR22NativeWindowSeparateStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-history")
	header := []byte("retained native header")
	proof := []byte("retained native proof")
	const hashBytes = 32
	// The bytes quota includes both 33-byte keys and both 16-byte values'
	// prefixes. Neither the quota nor the entry limit can fund another pair.
	const frame = 1 + hashBytes + 16
	limits := nativeWindowLimits{bytes: 2*frame + len(header) + len(proof), entries: 2}
	hash := bytes.Repeat([]byte{1}, hashBytes)
	other := bytes.Repeat([]byte{2}, hashBytes)
	origin := nativeWindowOrigin{epoch: 2, shard: core.MetachainShardId, time: 1000}

	owner, err := openNativeWindowStore(path, hashBytes, limits, 1, true, nil)
	require.NoError(t, err)
	put := func(h []byte, o nativeWindowOrigin, p []byte) error {
		return owner.retain(h, o, header, dataRetriever.ProofsUnit, p)
	}
	require.NoError(t, put(hash, origin, proof))
	require.NoError(t, put(hash, origin, proof))
	require.ErrorIs(t, put(hash, origin, []byte("changed proof")), errNativeWindowConflict)
	require.ErrorIs(t, put(other, origin, proof), errNativeWindowCapacity)
	read := func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
		return owner.read(unit, key, &origin.epoch)
	}
	raw, err := read(dataRetriever.MetaBlockUnit, other)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, raw)

	require.NoError(t, owner.Close())
	owner, err = openNativeWindowStore(path, hashBytes, limits, 1, false, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	got, err := read(dataRetriever.MetaBlockUnit, hash)
	require.NoError(t, err)
	require.Equal(t, header, got)
	got, err = read(dataRetriever.ProofsUnit, hash)
	require.NoError(t, err)
	require.Equal(t, proof, got)
	wrongEpoch := origin.epoch + 1
	got, err = owner.read(dataRetriever.ProofsUnit, hash, &wrongEpoch)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)

	const validity = 596_000
	require.NoError(t, owner.prune(origin.time+validity, validity, nil))
	got, err = read(dataRetriever.ProofsUnit, hash)
	require.NoError(t, err)
	require.Equal(t, proof, got)
	calls := 0
	require.NoError(t, owner.prune(origin.time+validity+1, validity, func(key []byte, o nativeWindowOrigin) (bool, error) {
		require.Equal(t, hash, key)
		require.Equal(t, origin, o)
		calls++
		return true, nil
	}))
	require.Equal(t, 1, calls)
	got, err = read(dataRetriever.ProofsUnit, hash)
	require.NoError(t, err)
	require.Equal(t, proof, got)
	require.NoError(t, owner.prune(origin.time+validity+1, validity, nil))
	got, err = read(dataRetriever.ProofsUnit, hash)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, got)
	origin.time += validity + 1
	require.NoError(t, put(other, origin, proof))
	got, err = read(dataRetriever.ProofsUnit, other)
	require.NoError(t, err)
	require.Equal(t, proof, got)
}

func TestQualR22NativeWindowSeparatelyEnforcesByteAndEntryBounds(t *testing.T) {
	const hashBytes = 32
	const size = 1 + hashBytes + nativeWindowOriginBytes + 1
	origin := nativeWindowOrigin{epoch: 2, shard: core.MetachainShardId, time: 1000}
	hash := bytes.Repeat([]byte{1}, hashBytes)
	header, proof := []byte("h"), []byte("p")
	for _, test := range []struct {
		name string
		cap  nativeWindowLimits
	}{
		{"bytes", nativeWindowLimits{bytes: 2*size - 1, entries: 3}},
		{"entries", nativeWindowLimits{bytes: 3 * size, entries: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native-history")
			owner, err := openNativeWindowStore(path, hashBytes, test.cap, 1, true, nil)
			require.NoError(t, err)
			require.NoError(t, owner.retain(hash, origin, header, dataRetriever.MetaBlockUnit, header))
			require.ErrorIs(t, owner.retain(hash, origin, header, dataRetriever.ProofsUnit, proof), errNativeWindowCapacity)
			raw, err := owner.read(dataRetriever.ProofsUnit, hash, &origin.epoch)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, raw)
			require.NoError(t, owner.Close())

			owner, err = openNativeWindowStore(path, hashBytes, test.cap, 1, false, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, owner.Close()) })
			require.ErrorIs(t, owner.retain(hash, origin, header, dataRetriever.ProofsUnit, proof), errNativeWindowCapacity)
			raw, err = owner.read(dataRetriever.MetaBlockUnit, hash, &origin.epoch)
			require.NoError(t, err)
			require.Equal(t, header, raw)
			raw, err = owner.read(dataRetriever.ProofsUnit, hash, &origin.epoch)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.Nil(t, raw)
		})
	}
}

func TestQualR22NativeWindowColdReopenRefusesInvalidLocalHistory(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	source := &drwaFinalityEvidence{marshaller: codec, hasher: hasher, windowTimeFlags: qualWindowTimeFlags()}
	header := &block.MetaBlockV3{Nonce: 17, Epoch: 2, Round: 21, TimestampMs: 12600,
		LastExecutionResult: &block.MetaExecutionResultInfo{}}
	raw, err := codec.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(raw))
	origin := nativeWindowOrigin{time: header.TimestampMs, epoch: header.Epoch, shard: core.MetachainShardId}
	unit := dataRetriever.MetaBlockUnit
	limits := nativeWindowLimits{bytes: 4096, entries: 2}
	for _, tc := range []struct {
		name   string
		origin nativeWindowOrigin
		bytes  int
		want   error
	}{
		{name: "forged_timestamp", origin: nativeWindowOrigin{time: origin.time + 1, epoch: origin.epoch, shard: origin.shard}, bytes: limits.bytes, want: drwa.ErrFinalityImport},
		{name: "wrong_writer_epoch", origin: nativeWindowOrigin{time: origin.time, epoch: origin.epoch + 1, shard: origin.shard}, bytes: limits.bytes, want: drwa.ErrFinalityImport},
		{name: "persisted_record_exceeds_bound", origin: origin, bytes: 1 + hasher.Size() + nativeWindowOriginBytes + len(raw) - 1, want: errNativeWindowCapacity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native-history")
			store, err := openNativeWindowStore(path, hasher.Size(), limits, 1, true, source.validateNativeWindowOrigin)
			require.NoError(t, err)
			require.NoError(t, store.retain(hash, origin, raw, unit, raw))
			require.NoError(t, store.Close())

			// Write only to the test's native database. Deliberately mismatch
			// local charge/coordinates while keeping the header and hash exact.
			db, err := leveldb.OpenFile(path, &opt.Options{ErrorIfMissing: true})
			require.NoError(t, err)
			key := nativeWindowKey(unit, hash)
			persisted := nativeWindowValue(tc.origin, raw)
			require.NoError(t, db.Put(key, persisted, &opt.WriteOptions{Sync: true}))
			require.NoError(t, db.Close())

			cold, err := openNativeWindowStore(path, hasher.Size(),
				nativeWindowLimits{bytes: tc.bytes, entries: limits.entries}, 1, false, source.validateNativeWindowOrigin)
			// Opening owns cleanup on refusal. Preserve the exact native cause
			// and require that the close did not attach a second failure.
			var joined interface{ Unwrap() []error }
			require.ErrorAs(t, err, &joined)
			require.Equal(t, []error{tc.want}, joined.Unwrap())
			require.EqualError(t, err, tc.want.Error())
			require.Nil(t, cold)
			confirmation, err := leveldb.OpenFile(path, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
			require.NoError(t, err)
			got, err := confirmation.Get(key, nil)
			require.NoError(t, err)
			require.Equal(t, persisted, got)
			require.NoError(t, confirmation.Close())
		})
	}
}
