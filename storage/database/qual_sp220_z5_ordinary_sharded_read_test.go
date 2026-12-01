package database

import (
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

type ordinaryReportPersisterCreator struct{}

func (*ordinaryReportPersisterCreator) CreateBasePersister(path string) (storage.Persister, error) {
	return NewLevelDB(path, 1, 10, 4, 0)
}

func (c *ordinaryReportPersisterCreator) IsInterfaceNil() bool { return c == nil }

// The generic sharded storage wrapper is exercised only with local report
// labels, an independent temporary database, and a read-only reopen stage.
func TestQualSP220Z5OrdinaryShardedRead(t *testing.T) {
	path := t.TempDir()
	input := map[string]string{"report-january": "clear", "report-february": "cloudy", "report-march": "sunny"}
	open := func() storage.Persister {
		ids, err := NewShardIDProvider(2)
		require.NoError(t, err)
		require.Equal(t, uint32(2), ids.NumberOfShards())
		db, err := NewShardedPersister(path, &ordinaryReportPersisterCreator{}, ids)
		require.NoError(t, err)
		return db
	}
	func() {
		fixture := open()
		defer func() { require.NoError(t, fixture.Close()) }()
		for key, value := range input {
			require.NoError(t, fixture.Put([]byte(key), []byte(value)))
		}
	}()
	db := open()
	defer func() { require.NoError(t, db.Close()) }()
	for key, value := range input {
		actual, err := db.Get([]byte(key))
		require.NoError(t, err)
		require.Equal(t, value, string(actual))
	}
	observed := make(map[string]string)
	db.RangeKeys(func(key, value []byte) bool {
		observed[string(key)] = string(value)
		return true
	})
	require.Equal(t, input, observed)
}
