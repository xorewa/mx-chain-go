package storageunit_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// Exercise the ordinary Unit's read-only enumeration on a disposable database
// with an empty cache and again after a normal cache-filling read.
func TestQualSP220Z5OrdinaryUnitReadView(t *testing.T) {
	path := t.TempDir()
	want := map[string]string{"report-01": "morning", "report-02": "afternoon", "report-03": "evening"}
	open := func() *storageunit.Unit {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, err)
		persist, err := database.NewLevelDB(path, 1, 10, 4, 0)
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, persist)
		if err != nil {
			_ = persist.Close()
		}
		require.NoError(t, err)
		return unit
	}
	func() {
		fixture := open()
		defer func() { require.NoError(t, fixture.Close()) }()
		for k, v := range want {
			require.NoError(t, fixture.Put([]byte(k), []byte(v)))
		}
	}()
	unit := open()
	defer func() { require.NoError(t, unit.Close()) }()
	read := func() map[string]string {
		got := make(map[string]string)
		count := 0
		unit.RangeKeys(func(k, v []byte) bool {
			count++
			got[string(k)] = string(v)
			return true
		})
		require.Equal(t, len(want), count)
		return got
	}
	require.Equal(t, want, read())
	actual, err := unit.Get([]byte("report-02"))
	require.NoError(t, err)
	require.Equal(t, "afternoon", string(actual))
	require.Equal(t, want, read())
}
