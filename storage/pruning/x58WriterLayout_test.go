package pruning

import (
	"reflect"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

func TestX58PrivateLayoutChecksEachShape(t *testing.T) {
	for _, value := range []reflect.Value{reflect.Value{}, reflect.ValueOf(7), reflect.ValueOf((*int)(nil))} {
		_, _, ok := drwaLevelDBFields(value)
		require.False(t, ok)
	}
	n := 1
	type promotedBase struct{ baseLevelDb *int }
	type nilEmbedded struct{ *promotedBase }
	type goodFields struct {
		mutDb sync.RWMutex
		db    *goleveldb.DB
	}
	foreign := &struct{ baseLevelDb *goodFields }{baseLevelDb: &goodFields{}}
	require.Nil(t, drwaLevelDBCommittedReader(foreign))
	require.Nil(t, drwaLevelDBCommittedSequence(foreign))
	type wrongMutex struct {
		mutDb int
		db    *goleveldb.DB
	}
	type wrongDB struct {
		mutDb sync.RWMutex
		db    int
	}
	type promotedMutex struct{ mutDb sync.RWMutex }
	type nilInner struct {
		*promotedMutex
		db *goleveldb.DB
	}
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"outer is not a struct", &n},
		{"base is missing", &struct{}{}},
		{"promoted base through nil pointer", &nilEmbedded{}},
		{"base is not a pointer", &struct{ baseLevelDb int }{1}},
		{"base is nil", &struct{ baseLevelDb *goodFields }{}},
		{"base points to another kind", &struct{ baseLevelDb *int }{&n}},
		{"fields are missing", &struct{ baseLevelDb *struct{} }{&struct{}{}}},
		{"promoted mutex through nil pointer", &struct{ baseLevelDb *nilInner }{&nilInner{}}},
		{"mutex has another type", &struct{ baseLevelDb *wrongMutex }{&wrongMutex{}}},
		{"database has another type", &struct{ baseLevelDb *wrongDB }{&wrongDB{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := drwaLevelDBFields(reflect.ValueOf(tc.value))
			require.False(t, ok)
		})
	}
	require.False(t, drwaDirectField(reflect.ValueOf(n), "baseLevelDb").IsValid())
	missing := reflect.ValueOf(&struct{}{})
	require.Nil(t, drwaLevelDBReadForLayout(missing))
	require.Nil(t, drwaLevelDBSequenceForLayout(missing))
}

func TestX58R2SnapshotSequenceParser(t *testing.T) {
	seq, err := drwaParseSnapshotSequence("leveldb.Snapshot{42}")
	require.NoError(t, err)
	require.Equal(t, uint64(42), seq)
	_, err = drwaParseSnapshotSequence("foreign.Snapshot{42}")
	require.Error(t, err)
	_, err = drwaParseSnapshotSequence("leveldb.Snapshot{42")
	require.Error(t, err)
	_, err = drwaParseSnapshotSequence("leveldb.Snapshot{not-a-number}")
	require.Error(t, err)
}
