package processing

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	disabledStatistics "github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// Y21 audit of 1a1725cc2bc4 (H1, H2; probes y21_audit_closed_registry_writer,
// y21_audit_identity_hold, y21_audit_hold_status and
// y21_audit_registry_missing_unit_guard), C30 audit of the same head (L1, L3,
// point 8) and C30 P-1. Only a record this node does not hold
// (errRegistryHistoryNotHeld) and a snapshot not at this node's current
// selection (errRegistrySnapshotNotCurrent) hold the window. A closed or
// closing store is one node-local store fault (H1, L1). A conflicting
// selection, a missing writer capability, a configuration fault and a walk
// refusal of this node's own stored chain stop (H2, point 8), through all
// four consumers of the hold predicate.
func TestQualC23Y21OnlyAbsentRecordsHold(t *testing.T) {
	for _, separate := range []bool{false, true} {
		layout := "legacy"
		if separate {
			layout = "separate"
		}
		t.Run(layout+"/closed-writer-is-a-store-fault", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			require.NoError(t, r.n.results.Close())
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			err := r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0])
			require.ErrorIs(t, err, storage.ErrPersisterAccess, "a closed writer is a node store fault, not absent history")
			qualC23RequireStoreStop(t, r, err, true)
		})
		t.Run(layout+"/selected-hash-mismatch", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			wrong := r.n.source.hasher.Compute("labelled synthetic conflicting settled hash")
			r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) {
				return r.headers[0].GetNonce(), wrong, 0
			}
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, drwa.ErrFinalityImport)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(cause))
			require.Error(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]), "a conflicting selected hash is not an absent record")
			require.False(t, r.n.source.registryOriginsUnknownHeld)
			require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
		})
		t.Run(layout+"/conflicting-selection-stops-before-the-walk", func(t *testing.T) {
			// A conflicting selection is refused before any history read, so
			// an absent ancestor on the same node cannot turn it into a hold.
			r := newQualC9R4Run(t, separate)
			r.removeAncestor(t)
			wrong := r.n.source.hasher.Compute("labelled synthetic conflicting settled hash")
			r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) {
				return r.headers[0].GetNonce(), wrong, 0
			}
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, drwa.ErrFinalityImport)
			require.NotErrorIs(t, cause, errRegistryHistoryNotHeld, "no history is read for a conflicting selection")
			require.Error(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]))
			require.False(t, r.n.source.registryOriginsUnknownHeld)
		})
		t.Run(layout+"/missing-writer-interface-is-configuration", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			service := r.n.source.storage.(*dataRetriever.ChainStorer)
			service.AddStorer(dataRetriever.ExecutionResultsUnit, &qualC23FailingGetStorer{Storer: r.n.results})
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, drwa.ErrFinalityImport)
			// C30 P-1 (3): this node's storage wiring, node-local; Y21's probe
			// asserted the earlier deterministic class.
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(cause))
			require.ErrorContains(t, cause, "DRWA node configuration")
			require.Error(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]), "an absent writer capability is not an absent record")
			require.False(t, r.n.source.registryOriginsUnknownHeld)
			require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
		})
		t.Run(layout+"/last-use-release-surfaces-a-selection-mismatch", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]), "a known snapshot archives the confirmed origin")
			require.Equal(t, r.frontier(0), r.n.source.windowFrontier)
			wrong := r.n.source.hasher.Compute("labelled synthetic conflicting settled hash")
			r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) {
				return r.headers[1].GetNonce(), wrong, 0
			}
			err := r.n.source.AdvanceNativeWindow(r.headers[1], r.hashes[1])
			require.ErrorIs(t, err, drwa.ErrFinalityImport, "the registry release does not withhold on a conflicting selection")
			require.False(t, r.n.source.registryOriginsUnknownHeld)
		})
		t.Run(layout+"/hold-does-not-degrade-or-stop", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.removeAncestor(t)
			statuses := map[string]string{}
			stops := 0
			r.n.source.statusHandler = &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(k, v string) { statuses[k] = v }}
			r.n.source.stopNode = func(string) { stops++ }
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]))
			require.True(t, r.n.source.registryOriginsUnknownHeld)
			require.Empty(t, statuses[metricDRWANativeHistoryStatus])
			require.Zero(t, stops)
			require.False(t, r.n.source.stopRequested)
			require.Nil(t, r.n.source.windowFault)
			require.False(t, r.n.source.windowRevoked)
		})

		// C30 L1: a closing store at each reader is one store fault.
		for _, closing := range []struct {
			name   string
			mutate func(t *testing.T, r *qualC9R4Run)
			cause  error
		}{
			{"header-store-closed", func(t *testing.T, r *qualC9R4Run) {
				qualC23FailHeaderRead(t, r, storage.ErrDBIsClosed)
			}, storage.ErrDBIsClosed},
			{"header-store-closing-during-the-read", func(t *testing.T, r *qualC9R4Run) {
				qualC23FailHeaderRead(t, r, leveldb.ErrClosed)
			}, leveldb.ErrClosed},
			{"writer-closing-during-the-read", func(t *testing.T, r *qualC9R4Run) {
				qualC23ReplaceWriter(t, r, errors.Join(storage.ErrKeyNotFound, leveldb.ErrClosed))
			}, leveldb.ErrClosed},
		} {
			t.Run(layout+"/"+closing.name+"-is-a-store-fault", func(t *testing.T) {
				r := newQualC9R4Run(t, separate)
				closing.mutate(t, r)
				r.n.source.persistedRegistrySelect = r.selection(0, false)
				err := r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0])
				qualC23RequireStoreStop(t, r, err, true)
				require.ErrorContains(t, err, closing.cause.Error(), "the reader's own text is kept")
			})
		}

		// C30 L3 (mutant A): a missing storage unit is this node's
		// configuration. Its "storer not found" text matches the not-found
		// text test, so only the exclusion keeps it from holding.
		t.Run(layout+"/missing-storage-unit-is-not-absent-history", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			unitFault := fmt.Errorf("%w for unit %s", dataRetriever.ErrStorerNotFound, r.n.headerUnit)
			require.True(t, storage.IsNotFoundInStorageErr(unitFault))
			qualC23FailHeaderRead(t, r, unitFault)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			err := r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0])
			qualC23RequireStoreStop(t, r, err, false)
			require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
			require.NotErrorIs(t, err, storage.ErrPersisterAccess)
		})

		// Point 8, group 1: a snapshot not at this node's current selection
		// stays a hold.
		t.Run(layout+"/selection-behind-the-given-header-holds", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[1], r.hashes[1])
			require.ErrorIs(t, cause, errRegistrySnapshotNotCurrent)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[1], r.hashes[1]))
			require.True(t, r.n.source.registryOriginsUnknownHeld)
			require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
			r.requireRetained(t)
		})
		t.Run(layout+"/reset-selection-holds", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.NoError(t, cause)
			require.NotNil(t, r.n.source.persistedRegistryProof)
			nonce, hash := r.headers[1].GetNonce(), r.hashes[1]
			r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) { return nonce, hash, 0 }
			_, _, cause = r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, errSettledSelectionAdvanced, "without a reset a newer selection defers")
			require.NotNil(t, r.n.source.persistedRegistryProof, "the deferral keeps the proof")
			r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) { return nonce, hash, 1 }
			_, _, cause = r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, errRegistrySnapshotNotCurrent, "a changed revision is a reset")
			require.True(t, r.n.source.registryOriginsUnknown(cause, "labelled step", r.headers[0]))
		})
		t.Run(layout+"/selection-changed-during-the-read", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			nonce, hash := r.headers[0].GetNonce(), r.hashes[0]
			wrong := r.n.source.hasher.Compute("labelled synthetic conflicting settled hash")
			for _, c := range []struct {
				name     string
				after    func() (uint64, []byte, uint64)
				holds    bool
				reported error
			}{
				{"revision", func() (uint64, []byte, uint64) { return nonce, hash, 1 }, true, errRegistrySnapshotNotCurrent},
				{"lower", func() (uint64, []byte, uint64) { return nonce - 1, hash, 0 }, true, errRegistrySnapshotNotCurrent},
				{"conflicting-hash", func() (uint64, []byte, uint64) { return nonce, wrong, 0 }, false, drwa.ErrFinalityImport},
			} {
				var calls atomic.Int32
				r.n.source.persistedRegistryProof = nil
				r.n.source.persistedRegistrySelect = func() (uint64, []byte, uint64) {
					if calls.Add(1) == 1 {
						return nonce, hash, 0
					}
					return c.after()
				}
				_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
				require.ErrorIs(t, cause, c.reported, c.name)
				require.Equal(t, c.holds, errors.Is(cause, errRegistrySnapshotNotCurrent), c.name)
				require.Equal(t, c.holds, r.n.source.registryOriginsUnknown(cause, "labelled step", r.headers[0]), c.name)
			}
		})

		// Point 8, group 2: configuration and walk refusals of this node's
		// own stored chain are node-local and stop.
		t.Run(layout+"/absent-origin-reader-is-configuration", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.n.source.persistedRegistryOrigins = nil
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.ErrorIs(t, cause, drwa.ErrFinalityImport)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(cause))
			require.ErrorContains(t, cause, "DRWA node configuration")
			require.False(t, r.n.source.registryOriginsUnknown(cause, "labelled step", r.headers[0]))
		})
		for _, refusal := range []struct {
			name   string
			mutate func(r *qualC9R4Run) error
		}{
			{"chain-id", func(r *qualC9R4Run) error {
				r.n.source.history.chainID = []byte("labelled synthetic other chain")
				return nil
			}},
			{"genesis-nonce", func(r *qualC9R4Run) error {
				r.n.source.history.genesisNonce = r.headers[2].GetNonce()
				return nil
			}},
			{"integrity", func(r *qualC9R4Run) error {
				cause := errors.New("labelled synthetic stored header integrity")
				r.n.source.history.integrity = &processMock.HeaderIntegrityVerifierStub{VerifyCalled: func(data.HeaderHandler) error { return cause }}
				return cause
			}},
			{"construction", func(r *qualC9R4Run) error {
				cause := errors.New("labelled synthetic stored header ancestry")
				r.n.source.history.validator = &factoryMock.HeaderValidatorStub{IsHeaderConstructionValidCalled: func(data.HeaderHandler, data.HeaderHandler) error {
					return cause
				}}
				return cause
			}},
		} {
			t.Run(layout+"/walk-refuses-own-chain-"+refusal.name+"-stops", func(t *testing.T) {
				r := newQualC9R4Run(t, separate)
				cause := refusal.mutate(r)
				r.n.source.persistedRegistrySelect = r.selection(0, false)
				_, _, snapshotErr := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
				require.ErrorIs(t, snapshotErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(snapshotErr), "this node's own stored chain")
				require.ErrorContains(t, snapshotErr, "persisted registry walk")
				if cause != nil {
					require.ErrorIs(t, snapshotErr, cause, "the walk's cause is kept")
				}
				err := r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0])
				require.Error(t, err)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.False(t, nativeHistoryFaultConfined(err))
				require.False(t, r.n.source.registryOriginsUnknownHeld)
				require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
			})
		}

		// C30 P-1 (4): the production storage service of a persisted DRWA
		// start retains the replay archive. Its results unit is the replay
		// wrapper of the writer; a node that holds its own history completes
		// the registry snapshot and advances.
		t.Run(layout+"/replay-archive-results-unit-completes-the-snapshot", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			results := qualC23ReplayArchiveResultsUnit(t, r)
			service := r.n.source.storage.(*dataRetriever.ChainStorer)
			service.AddStorer(dataRetriever.ExecutionResultsUnit, results)
			r.n.source.persistedRegistrySelect = r.selection(0, false)
			_, _, cause := r.n.source.registryWindowSnapshot(r.headers[0], r.hashes[0])
			require.NoError(t, cause, "results unit %T", results)
			r.n.source.persistedRegistryProof = nil
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[0], r.hashes[0]))
			require.False(t, r.n.source.registryOriginsUnknownHeld, "no hold for a node that holds its history")
			require.Equal(t, r.frontier(0), r.n.source.windowFrontier, "the window advances")
		})
	}
	t.Run("not-held-predicate-excludes-unit-and-access-faults", func(t *testing.T) {
		for _, unitFault := range []error{dataRetriever.ErrNoSuchStorageUnit, dataRetriever.ErrStorerNotFound} {
			require.False(t, registryHistoryNotHeld(errors.Join(storage.ErrKeyNotFound, unitFault)))
			require.False(t, registryHistoryNotHeld(fmt.Errorf("%w: labelled unit", unitFault)))
		}
		require.False(t, registryHistoryNotHeld(errors.Join(storage.ErrKeyNotFound, storage.ErrPersisterAccess)))
		require.True(t, registryHistoryNotHeld(storage.ErrKeyNotFound))
		require.True(t, registryHistoryNotHeld(storage.ErrPersisterNotFoundForEpoch))
	})
}

func qualC23RequireStoreStop(t *testing.T, r *qualC9R4Run, err error, access bool) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, errRegistryHistoryNotHeld)
	require.False(t, nativeHistoryFaultConfined(err), "a block-storage fault is not confined to native DRWA history")
	if access {
		require.ErrorIs(t, err, storage.ErrPersisterAccess)
		require.ErrorIs(t, err, storage.ErrDBIsClosed)
		require.NotErrorIs(t, err, leveldb.ErrClosed)
	}
	require.False(t, r.n.source.registryOriginsUnknownHeld)
	require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
}

func qualC23FailHeaderRead(t *testing.T, r *qualC9R4Run, err error) {
	t.Helper()
	service, ok := r.n.source.storage.(*dataRetriever.ChainStorer)
	require.True(t, ok)
	headers, getErr := service.GetStorer(r.n.headerUnit)
	require.NoError(t, getErr)
	service.AddStorer(r.n.headerUnit, &qualC23FailingGetStorer{Storer: headers, key: bytes.Clone(r.n.originHash), err: err})
}

// qualC23ReplayArchiveResultsUnit builds a shard storage service with the
// real storage factory and the DRWA replay archive retained, and copies this
// node's committed results into its execution-results unit.
func qualC23ReplayArchiveResultsUnit(t *testing.T, r *qualC9R4Run) storage.Storer {
	t.Helper()
	path, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
	require.NoError(t, err)
	epoch := r.n.origin.GetEpoch()
	cfg := testscommon.GetGeneralConfig()
	// The production writer layout (a serial LevelDB) with a short batch.
	cfg.ExecutionResultsStorage.DB.Type = string(storageunit.LvlDBSerial)
	cfg.ExecutionResultsStorage.DB.BatchDelaySeconds = 1
	f, err := storageFactory.NewStorageServiceFactory(storageFactory.StorageServiceFactoryArgs{
		Config: cfg, ShardCoordinator: storageMock.NewShardCoordinatorMock(r.n.origin.GetShardID(), 3),
		PathManager: path, EpochStartNotifier: &storageMock.EpochStartNotifierStub{},
		NodeTypeProvider:   &nodeTypeProviderMock.NodeTypeProviderStub{},
		StorageType:        storageFactory.ProcessStorageService,
		ManagedPeersHolder: &testscommon.ManagedPeersHolderStub{}, StateStatsHandler: disabledStatistics.NewStateStatistics(),
		CurrentEpoch: epoch, RetainDRWAReplayHistory: true, DRWAReplayHashSize: sha256.Size,
	})
	require.NoError(t, err)
	archived, err := f.CreateForShard()
	require.NoError(t, err)
	t.Cleanup(func() { _ = archived.CloseAll() })
	results, err := archived.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	writer, ok := results.(persistedRegistryWriter)
	require.True(t, ok, "results unit %T has the persisted writer capability", results)
	expected := make(map[string][]byte)
	for _, key := range append([][]byte{r.n.originHash, r.n.settledHash}, r.hashes...) {
		raw, getErr := r.n.results.Get(key)
		if getErr != nil {
			continue
		}
		require.NoError(t, results.PutInEpoch(key, raw, epoch))
		expected[string(key)] = raw
	}
	require.NotEmpty(t, expected)
	var verifyErr error
	require.Eventually(t, func() bool {
		verifyErr = writer.VerifyPersistedWriterBatch(epoch, expected)
		return verifyErr == nil
	}, time.Minute, 10*time.Millisecond, "the copied results are committed")
	require.NoError(t, verifyErr)
	return results
}
