package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestQualR22WindowStoreColdIntegrity(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	hash, raw := hasher.Compute("fixture header"), []byte("fixture header")
	origin := nativeWindowOrigin{time: 100, epoch: 2, shard: core.MetachainShardId}
	headerUnit, proofUnit := dataRetriever.MetaBlockUnit, dataRetriever.ProofsUnit
	limits := nativeWindowLimits{bytes: 4096, entries: 8}
	for _, tc := range []struct {
		name       string
		key, value []byte
		remove     bool
		cause      error
	}{
		{"missing frontier", nativeWindowFrontierKey, nil, true, leveldb.ErrNotFound},
		{"malformed frontier", nativeWindowFrontierKey, []byte{1}, false, errNativeWindowConflict},
		{"malformed key", []byte("invalid key"), []byte("invalid value"), false, errNativeWindowConflict},
		{"inapplicable unit", nativeWindowKey(dataRetriever.ReceiptsUnit, hash), nativeWindowValue(origin, raw), false, errNativeWindowConflict},
		{"group without its writer header", nativeWindowKey(headerUnit, hash), nil, true, errNativeWindowConflict},
		{"inconsistent group coordinates", nativeWindowKey(proofUnit, hash), nativeWindowValue(nativeWindowOrigin{time: 101, epoch: 2, shard: origin.shard}, []byte("proof")), false, errNativeWindowConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native")
			s, err := openNativeWindowStore(path, hasher.Size(), limits, 1, true, nil)
			require.NoError(t, err)
			require.NoError(t, s.retain(hash, origin, raw, proofUnit, []byte("proof")))
			require.NoError(t, s.Close())

			// Corrupt only this temporary local database, after a valid close.
			db, err := leveldb.OpenFile(path, &opt.Options{ErrorIfMissing: true})
			require.NoError(t, err)
			if tc.remove {
				require.NoError(t, db.Delete(tc.key, &opt.WriteOptions{Sync: true}))
			} else {
				require.NoError(t, db.Put(tc.key, tc.value, &opt.WriteOptions{Sync: true}))
			}
			require.NoError(t, db.Close())

			s, err = openNativeWindowStore(path, hasher.Size(), limits, 1, false, nil)
			require.Nil(t, s)
			var joined interface{ Unwrap() []error }
			require.ErrorAs(t, err, &joined)
			require.Len(t, joined.Unwrap(), 1)
			require.True(t, joined.Unwrap()[0] == tc.cause)
			db, err = leveldb.OpenFile(path, &opt.Options{ErrorIfMissing: true, ReadOnly: true})
			require.NoError(t, err)
			defer func() { require.NoError(t, db.Close()) }()
			value, err := db.Get(tc.key, nil)
			if tc.remove {
				require.Equal(t, leveldb.ErrNotFound, err)
				require.Nil(t, value)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.value, value)
			}
		})
	}
}

func TestQualR22WindowStoreOwnerAndPhysicalFailures(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	raw, proof := []byte("fixture header"), []byte("fixture proof")
	hash := hasher.Compute(string(raw))
	origin := nativeWindowOrigin{time: 100, epoch: 2, shard: core.MetachainShardId}
	unit := dataRetriever.MetaBlockUnit
	limits := nativeWindowLimits{bytes: 4096, entries: 8}
	makeStore := func(t *testing.T) (*nativeWindowStore, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "native")
		s, err := openNativeWindowStore(path, hasher.Size(), limits, 1, true, nil)
		require.NoError(t, err)
		require.NoError(t, s.retain(hash, origin, raw, dataRetriever.ProofsUnit, proof))
		return s, path
	}
	t.Run("constructor refuses path misuse", func(t *testing.T) {
		base := t.TempDir()
		s, err := openNativeWindowStore("relative", hasher.Size(), limits, 1, true, nil)
		require.Equal(t, errNativeWindowCapacity, err)
		require.Nil(t, s)
		path := filepath.Join(base, "missing")
		s, err = openNativeWindowStore(path, hasher.Size(), limits, 1, false, nil)
		require.ErrorIs(t, err, os.ErrNotExist)
		require.NoFileExists(t, path)
		require.Nil(t, s)
		file := filepath.Join(base, "not a directory")
		require.NoError(t, os.WriteFile(file, raw, 0600))
		s, err = openNativeWindowStore(file, hasher.Size(), limits, 1, true, nil)
		require.Equal(t, errNativeWindowConflict, err)
		require.Nil(t, s)
		got, err := os.ReadFile(file)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		holder, path := makeStore(t)
		defer func() { require.NoError(t, holder.Close()) }()
		s, err = openNativeWindowStore(path, hasher.Size(), limits, 1, false, nil)
		require.Error(t, err)
		require.Nil(t, s)
		got, err = holder.read(unit, hash, &origin.epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
	})
	t.Run("keeper refusal leaves frontier and group unchanged", func(t *testing.T) {
		s, _ := makeStore(t)
		defer func() { require.NoError(t, s.Close()) }()
		require.Equal(t, errNativeWindowConflict, s.retain(hash, origin, nil, unit, raw))
		moved := origin
		moved.time++
		require.Equal(t, errNativeWindowConflict, s.retain(hash, moved, raw, unit, raw))
		errKeep := errors.New("owner cannot classify requested release")
		require.Equal(t, errKeep, s.prune(102, 1, func(got []byte, observed nativeWindowOrigin) (bool, error) {
			require.Equal(t, hash, got)
			require.Equal(t, origin, observed)
			return false, errKeep
		}))
		require.Zero(t, s.frontier)
		require.NoError(t, s.prune(101, 1, nil))
		require.NoError(t, s.prune(100, 1, nil))
		require.Equal(t, uint64(101), s.frontier)
		got, err := s.read(unit, hash, &origin.epoch)
		require.NoError(t, err)
		require.Equal(t, raw, got)
		absent, err := s.records(hasher.Compute("different writer"))
		require.Equal(t, storage.ErrKeyNotFound, err)
		require.Nil(t, absent)
		require.NoError(t, s.matches(finalityEvidencePin{Unit: dataRetriever.UserAccountsUnit, Hash: hash}))
		wrongEpoch := origin.epoch + 1
		require.Equal(t, drwa.ErrFinalityImport, s.matches(finalityEvidencePin{Unit: unit, Hash: hash, Epoch: wrongEpoch, Record: raw}))
	})
	t.Run("corrupt live record is not returned or pruned as complete", func(t *testing.T) {
		s, _ := makeStore(t)
		defer func() { require.NoError(t, s.Close()) }()
		key := nativeWindowKey(dataRetriever.ProofsUnit, hash)
		require.NoError(t, s.db.Put(key, []byte{1}, &opt.WriteOptions{Sync: true}))
		value, err := s.read(dataRetriever.ProofsUnit, hash, &origin.epoch)
		require.Equal(t, errNativeWindowConflict, err)
		require.Nil(t, value)
		records, err := s.records(hash)
		require.Equal(t, errNativeWindowConflict, err)
		require.Nil(t, records)
		require.NoError(t, s.db.Delete(key, &opt.WriteOptions{Sync: true}))
		require.Equal(t, leveldb.ErrNotFound, s.retain(hash, origin, raw, dataRetriever.ProofsUnit, proof))
		value, err = s.read(dataRetriever.ProofsUnit, hash, &origin.epoch)
		require.Equal(t, leveldb.ErrNotFound, err)
		require.Nil(t, value)
		require.Equal(t, 2, s.entries)
		value, err = s.read(unit, hash, &origin.epoch)
		require.NoError(t, err)
		require.Equal(t, raw, value)
	})
	t.Run("closed storage owner reports exact unavailability", func(t *testing.T) {
		s, _ := makeStore(t)
		require.NoError(t, s.Close())
		require.NoError(t, s.Close())
		require.Equal(t, leveldb.ErrClosed, s.retain(hash, origin, raw, unit, raw))
		require.Equal(t, leveldb.ErrClosed, s.prune(102, 1, nil))
		got, err := s.read(unit, hash, &origin.epoch)
		require.Equal(t, leveldb.ErrClosed, err)
		require.Nil(t, got)
		records, err := s.records(hash)
		require.Equal(t, leveldb.ErrClosed, err)
		require.Nil(t, records)
		expired, err := s.expiredLocal(102, 1, origin.shard)
		require.Equal(t, leveldb.ErrClosed, err)
		require.Nil(t, expired)
	})
	t.Run("failed native write latches cause and cold reopen retains old state", func(t *testing.T) {
		for _, op := range []string{"retain", "prune"} {
			t.Run(op, func(t *testing.T) {
				s, path := makeStore(t)
				require.NoError(t, s.db.Close())
				var err error
				switch op {
				case "retain":
					extra := []byte("an extra record")
					err = s.retain(hasher.Compute(string(extra)), origin, extra, unit, extra)
				case "prune":
					err = s.prune(102, 1, nil)
				}
				require.Equal(t, leveldb.ErrClosed, err)
				require.Equal(t, leveldb.ErrClosed, s.failure)
				require.Equal(t, leveldb.ErrClosed, s.retain(hash, origin, raw, unit, raw))
				require.Equal(t, leveldb.ErrClosed, s.prune(102, 1, nil))
				records, err := s.records(hash)
				require.Equal(t, leveldb.ErrClosed, err)
				require.Nil(t, records)
				value, err := s.read(unit, hash, &origin.epoch)
				require.Equal(t, leveldb.ErrClosed, err)
				require.Nil(t, value)
				expired, err := s.expiredLocal(102, 1, origin.shard)
				require.Equal(t, leveldb.ErrClosed, err)
				require.Nil(t, expired)
				reopened, err := openNativeWindowStore(path, hasher.Size(), limits, 1, false, nil)
				require.NoError(t, err)
				defer func() { require.NoError(t, reopened.Close()) }()
				require.Zero(t, reopened.frontier)
				require.Equal(t, 2, reopened.entries)
				value, err = reopened.read(dataRetriever.ProofsUnit, hash, &origin.epoch)
				require.NoError(t, err)
				require.Equal(t, proof, value)
			})
		}
	})
}
