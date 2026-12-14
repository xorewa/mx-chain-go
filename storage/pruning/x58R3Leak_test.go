package pruning

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

func TestX53R3DestroyedEpochReleasesSequenceState(t *testing.T) {
	path := t.TempDir()
	native, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	var version atomic.Uint64
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return native, nil }},
		version:          &version,
	}
	p, err := factory.Create(path)
	require.NoError(t, err)
	require.Contains(t, factory.writes, path)
	require.NoError(t, p.Close())
	require.NoError(t, p.DestroyClosed())
	require.NotContains(t, factory.writes, path, "a permanently destroyed epoch must release its sequence state")
}
