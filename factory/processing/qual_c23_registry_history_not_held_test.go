package processing

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C23 (C16 live 24-node run on d3b60a97d6e9; C9 round-4 reading of the run's
// databases): on a persisted shard start the registry snapshot walks this
// node's stored headers from the settled head back to the role's original
// genesis (verifyPersistedRegistryHistory). A node shuffled into the shard
// never stored the shard's earlier headers, and epoch cleaning removes them
// on every node, so the first failing read is the stored-header read of the
// first absent ancestor (readCanonicalStoredHeader, the header unit Get).
// That record is absent from correctly pruned storage, so the snapshot is
// unknown and the window holds. The window frontier then stays at its last
// value before the first expiry, at every later settled header.
//
// A1 (Claude A ruling): only an absent record of this node's pruned or
// shuffled storage holds. A store read error, a configuration or identity
// fault, and stored content that is not the committed record keep the
// round-1 stop: the advance returns a node-local window fault.
func TestQualC23RegistryHistoryNotHeld(t *testing.T) {
	for _, separate := range []bool{false, true} {
		name := "legacy"
		if separate {
			name = "separate"
		}
		t.Run(name+"/absent-ancestor-holds-and-the-frontier-stays", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.removeAncestor(t)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, err := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "the absent ancestor is this node's storage")
			require.True(t, drwa.NativeHistoryNotHeld(err), "the cause is the header unit's not-found read")
			require.ErrorIs(t, err, errRegistryHistoryNotHeld, "the read itself marks the record not held")
			for i := range r.headers {
				r.n.source.persistedRegistrySelect = r.selection(i, false)
				require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[i], r.hashes[i]), "an absent record holds (settled %d)", i)
				require.Equal(t, r.frontierBefore, r.n.source.windowFrontier, "the frontier stays at every settled header")
				require.True(t, r.n.source.registryOriginsUnknownHeld)
			}
			require.Greater(t, r.frontier(2)-r.frontier(0), r.n.source.windowValidity)
			r.requireRetained(t)

			// The registry class's readiness gate reads the same snapshot: on
			// such a node DRWA registry operations are refused node-local,
			// while the window holds and ordinary processing continues.
			r.n.source.persistedRegistrySelect = nil
			ready := r.n.source.RegistrySettlementReady()
			require.ErrorIs(t, ready, errRegistryHistoryNotHeld)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(ready))
		})
		t.Run(name+"/absent-writer-record-holds", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			require.NoError(t, r.n.results.RemoveFromCurrentEpoch(r.n.originHash))
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]))
			require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
			require.True(t, r.n.source.registryOriginsUnknownHeld)
			r.requireRetained(t)
		})
		for _, stop := range []struct {
			name   string
			mutate func(t *testing.T, r *qualC9R4Run)
		}{
			{"stored-header-bytes-not-the-committed-record", func(t *testing.T, r *qualC9R4Run) {
				headers, err := r.n.source.storage.GetStorer(r.n.headerUnit)
				require.NoError(t, err)
				require.NoError(t, headers.RemoveFromCurrentEpoch(r.n.originHash))
				corrupt := append(bytes.Clone(r.n.originRaw), 0x01)
				require.NoError(t, headers.Put(r.n.originHash, corrupt))
			}},
			{"nonce-index-names-another-header", func(t *testing.T, r *qualC9R4Run) {
				index, err := r.n.source.storage.GetStorer(dataRetriever.GetHdrNonceHashDataUnit(r.n.origin.GetShardID()))
				require.NoError(t, err)
				key := r.n.source.history.nonce.ToByteSlice(r.n.origin.GetNonce())
				require.NoError(t, index.RemoveFromCurrentEpoch(key))
				require.NoError(t, index.Put(key, r.n.source.hasher.Compute("labelled synthetic other header")))
			}},
			{"header-store-read-fault", func(t *testing.T, r *qualC9R4Run) {
				service, ok := r.n.source.storage.(*dataRetriever.ChainStorer)
				require.True(t, ok)
				headers, err := service.GetStorer(r.n.headerUnit)
				require.NoError(t, err)
				service.AddStorer(r.n.headerUnit, &qualC23FailingGetStorer{Storer: headers, key: bytes.Clone(r.n.originHash),
					err: errors.New("labelled synthetic header store read fault")})
			}},
			{"deployment-identity-fault", func(t *testing.T, r *qualC9R4Run) {
				r.n.source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
			}},
			{"writer-committed-read-fault", func(t *testing.T, r *qualC9R4Run) {
				qualC23ReplaceWriter(t, r, errors.Join(storage.ErrKeyNotFound,
					fmt.Errorf("%w: labelled synthetic committed writer read fault", storage.ErrPersisterAccess)))
			}},
			{"writer-record-not-the-committed-result", func(t *testing.T, r *qualC9R4Run) {
				qualC23ReplaceWriter(t, r, errors.Join(storage.ErrKeyNotFound, pruning.ErrDRWAWriterRecordMismatch))
			}},
		} {
			t.Run(name+"/"+stop.name+"-stops", func(t *testing.T) {
				r := newQualC9R4Run(t, separate)
				stop.mutate(t, r)
				r.n.source.persistedRegistrySelect = r.selection(0, false)
				err := r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0])
				require.Error(t, err, "a node-local fault that is not an absent record stops as before")
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.False(t, r.n.source.registryOriginsUnknownHeld)
				require.NotErrorIs(t, err, errRegistryHistoryNotHeld)
				require.Equal(t, r.frontierBefore, r.n.source.windowFrontier, "nothing advanced")
				r.requireRetained(t)
			})
		}
	}
}

// qualC23FailingGetStorer fails one key's read with a store error that is
// not a not-found error.
type qualC23FailingGetStorer struct {
	storage.Storer
	key []byte
	err error
}

func (s *qualC23FailingGetStorer) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, s.key) {
		return nil, s.err
	}
	return s.Storer.Get(key)
}

// qualC23Writer is the node's real results unit whose batch verification
// returns a fixed error.
type qualC23Writer struct {
	storage.Storer
	real persistedRegistryWriter
	err  error
}

func (w *qualC23Writer) VerifyPersistedWriterBatch(uint32, map[string][]byte) error { return w.err }

func (w *qualC23Writer) EpochStorageRevision() (uint64, bool) { return w.real.EpochStorageRevision() }

func qualC23ReplaceWriter(t *testing.T, r *qualC9R4Run, err error) {
	service, ok := r.n.source.storage.(*dataRetriever.ChainStorer)
	require.True(t, ok)
	results, getErr := service.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, getErr)
	real, ok := results.(persistedRegistryWriter)
	require.True(t, ok)
	service.AddStorer(dataRetriever.ExecutionResultsUnit, &qualC23Writer{Storer: results, real: real, err: err})
}
