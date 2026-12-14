package factory

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestX51ReplayHashPublicationSeparatesNativeAliases(t *testing.T) {
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	storer := &replayHistoryStorer{history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}

	alias := []byte("nonce-index")
	require.NoError(t, storer.retainHash(alias, []byte("alias value")))
	require.NoError(t, storer.commitHash(alias, []byte("alias value")))
	_, err = db.Get(replayHistoryKey(storer.unit, alias), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
	_, err = db.Get(replayPendingLiveKey(storer.unit, alias), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)

	payload := []byte("canonical header")
	hash := sha256.Sum256(payload)
	require.NoError(t, storer.retainHash(hash[:], payload))
	staged, err := db.Get(replayPendingLiveKey(storer.unit, hash[:]), nil)
	require.NoError(t, err)
	require.Equal(t, payload, staged)
	_, err = db.Get(replayHistoryKey(storer.unit, hash[:]), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)

	require.NoError(t, storer.commitHash(hash[:], payload))
	committed, err := db.Get(replayHistoryKey(storer.unit, hash[:]), nil)
	require.NoError(t, err)
	require.Equal(t, payload, committed)
	_, err = db.Get(replayPendingLiveKey(storer.unit, hash[:]), nil)
	require.ErrorIs(t, err, leveldb.ErrNotFound)
}

func TestX51ReplayHashPublicationRefusesClosedArchive(t *testing.T) {
	db, err := leveldb.OpenFile(filepath.Join(t.TempDir(), "history"), &opt.Options{Strict: opt.StrictAll})
	require.NoError(t, err)
	require.NoError(t, db.Close())
	storer := &replayHistoryStorer{history: db, unit: dataRetriever.MetaBlockUnit, hashSize: sha256.Size}
	payload := []byte("closed archive")
	hash := sha256.Sum256(payload)
	require.ErrorIs(t, storer.retainHash(hash[:], payload), leveldb.ErrClosed)
	require.ErrorIs(t, storer.commitHash(hash[:], payload), leveldb.ErrClosed)
}
