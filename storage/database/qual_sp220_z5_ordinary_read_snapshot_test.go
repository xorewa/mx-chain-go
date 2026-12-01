package database

import (
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
)

// Verify a read-only view of a disposable ordinary report database after
// reopening it. The fixture contains no account, protocol or protected keys.
func TestQualSP220Z5OrdinaryReadSnapshot(t *testing.T) {
	constructors := []struct {
		name string
		open func(string) (storage.Persister, error)
	}{
		{"level", func(p string) (storage.Persister, error) { return NewLevelDB(p, 1, 10, 4, 0) }},
		{"serial", func(p string) (storage.Persister, error) { return NewSerialDB(p, 1, 10, 4, 0) }},
	}
	for _, tc := range constructors {
		t.Run(tc.name, func(t *testing.T) {
			path := t.TempDir()
			expected := map[string]string{"report-summary": "Daily summary", "report-café": "Morning edition", "report-notes": "No additional notes"}
			func() {
				fixture, err := tc.open(path)
				require.NoError(t, err)
				defer func() { require.NoError(t, fixture.Close()) }()
				for key, value := range expected {
					require.NoError(t, fixture.Put([]byte(key), []byte(value)))
				}
			}()
			db, err := tc.open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, db.Close()) }()
			readAll := func() map[string]string {
				got := make(map[string]string)
				count := 0
				db.RangeKeys(func(key, value []byte) bool {
					count++
					got[string(key)] = string(value)
					return true
				})
				require.Equal(t, len(expected), count)
				return got
			}
			require.Equal(t, expected, readAll())
			require.Equal(t, expected, readAll())
		})
	}
}
