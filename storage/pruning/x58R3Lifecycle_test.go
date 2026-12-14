package pruning

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

func TestX58R3PermanentDestroyReleasesPathStateOnlyOnSuccess(t *testing.T) {
	for _, tc := range []struct {
		name    string
		destroy func(*drwaWriterPersister) error
	}{
		{"open", (*drwaWriterPersister).Destroy},
		{"closed", (*drwaWriterPersister).DestroyClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var version atomic.Uint64
			failure := errors.New("destroy failed")
			destroyErr := error(failure)
			stub := &mock.PersisterStub{
				DestroyCalled:       func() error { return destroyErr },
				DestroyClosedCalled: func() error { return destroyErr },
			}
			factory := &drwaWriterFactory{
				writes:  map[string]*drwaWriterPathWrites{"epoch": {valid: true}},
				removed: map[string]map[string]*drwaRemovalFence{"epoch": {"writer": {}}},
				version: &version,
			}
			p := &drwaWriterPersister{Persister: stub, owner: factory, path: "epoch"}
			require.NoError(t, p.Close())
			require.Contains(t, factory.writes, "epoch", "temporary close retains sequence state")
			require.Contains(t, factory.removed, "epoch", "temporary close retains fences")
			require.ErrorIs(t, tc.destroy(p), failure)
			require.Contains(t, factory.writes, "epoch", "failed destruction retains sequence state")
			require.Contains(t, factory.removed, "epoch", "failed destruction retains fences")
			require.Zero(t, version.Load())
			destroyErr = nil
			require.NoError(t, tc.destroy(p))
			require.NotContains(t, factory.writes, "epoch")
			require.NotContains(t, factory.removed, "epoch")
			require.Equal(t, uint64(1), version.Load())
		})
	}
}
