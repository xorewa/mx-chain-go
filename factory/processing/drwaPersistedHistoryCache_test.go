package processing

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x10HistoryReadCounter struct {
	dataRetriever.StorageService
	headerUnit dataRetriever.UnitType
	headers    int
	beforeGet  func()
}

// The native serial persister actually removes the key in its timer batch.
// The read seam makes the handoff deterministic by exposing the prior durable
// value while that batch is outstanding, as native Get can do after the
// tombstone leaves its pending buffer and before the database write executes.
type x10SerialWriterHandoff struct {
	storage.Persister
	key, oldValue []byte
	exposeOld     bool
}

// ReadPersistedWriterRecords reads the committed serial database. The fixture
// scans it; the production adapter reads exact keys from the same state.
func (w *x10SerialWriterHandoff) ReadPersistedWriterRecords(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
	for _, key := range keys {
		value := w.persisted(key)
		if !visit(key, value, value != nil) {
			return nil
		}
	}
	return nil
}

func (w *x10SerialWriterHandoff) Get(key []byte) ([]byte, error) {
	if w.exposeOld && bytes.Equal(w.key, key) {
		return bytes.Clone(w.oldValue), nil
	}
	return w.Persister.Get(key)
}

func (w *x10SerialWriterHandoff) persisted(key []byte) []byte {
	var value []byte
	w.Persister.RangeKeys(func(storedKey, raw []byte) bool {
		if bytes.Equal(storedKey, key) {
			value = bytes.Clone(raw)
		}
		return value == nil
	})
	return value
}

func (r *x10HistoryReadCounter) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if unit == r.headerUnit {
		r.headers++
		if r.beforeGet != nil {
			r.beforeGet()
		}
	}
	return r.StorageService.Get(unit, key)
}

// Synthetic selected storage and rooted role anchor, below the provenance
// interface. This fixture supplies no original-generation provenance pin.
func TestX10PersistedRegistryHistoryBeyondBudget(t *testing.T) {
	const shard, epoch, budget, length = uint32(1), uint32(2), 2048, 48
	for _, mode := range []string{"complete", "incomplete", "same-result", "bad-cached-summary", "duplicate-carry",
		"reorg", "higher-reorg", "rollback", "reset", "closed-identity", "bad-head-index", "unavailable-detached-root",
		"pruned-writer", "removed-writer", "serial-background-delete", "rotation-during-read", "swapped-writer", "malformed-carry", "regressed-result", "invalid-summary", "unexpected-window-header", "over-budget-unmatched-results", "oversized-header",
		"selector-replaced", "selector-reset-lower"} {
		t.Run(mode, func(t *testing.T) {
			accounts := nativeHistoryTestAccounts(t, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
			t.Cleanup(func() { require.NoError(t, accounts.Close()) })
			pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, shard, accounts)
			store := pcf.data.StorageService().(*dataRetriever.ChainStorer)
			mar, hasher, nonce := pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.coreData.Uint64ByteSliceConverter()
			headerUnit, nonceUnit := dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard)
			var writerEpochAction epochStart.ActionHandler
			var handoff *x10SerialWriterHandoff
			for _, unit := range []dataRetriever.UnitType{headerUnit, nonceUnit, dataRetriever.ExecutionResultsUnit} {
				var storer storage.Storer
				var action epochStart.ActionHandler
				if mode == "serial-background-delete" && unit == dataRetriever.ExecutionResultsUnit {
					storer, action = x10EvidenceWriterStorer(t, t.TempDir(), epoch, func(path string) (storage.Persister, error) {
						db, err := database.NewSerialDB(path, 2, 100, 10, 0)
						if err != nil {
							return nil, err
						}
						if filepath.Base(path) != fmt.Sprint(epoch) {
							return db, nil
						}
						handoff = &x10SerialWriterHandoff{Persister: db}
						return handoff, nil
					})
				} else if unit == dataRetriever.ExecutionResultsUnit {
					storer, action = x10EvidenceWriterStorer(t, t.TempDir(), epoch, nil)
				} else {
					storer, action = qualEvidenceNativeStorer(t, t.TempDir(), unit, epoch)
				}
				store.AddStorer(unit, storer)
				if unit == dataRetriever.ExecutionResultsUnit {
					writerEpochAction = action
				}
			}
			store.SetEpochForPutOperation(epoch)
			genesis := pcf.data.Blockchain().GetGenesisHeader()
			genesisRaw, err := mar.Marshal(genesis)
			require.NoError(t, err)
			genesisHash := hasher.Compute(string(genesisRaw))
			require.NoError(t, pcf.prepareGenesisBlock(map[uint32]data.HeaderHandler{shard: genesis}))
			versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "x10")
			require.NoError(t, err)
			integrity, err := headerCheck.NewHeaderIntegrityVerifier(genesis.GetChainID(), versions)
			require.NoError(t, err)
			validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
				Hasher: hasher, Marshalizer: mar, EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(),
			})
			require.NoError(t, err)
			root := genesis.GetRootHash()
			hashes := [][]byte{genesisHash}
			results := []*block.BaseExecutionResult{nil}
			retainedBytes := len(genesisRaw)
			appendHeader := func(parent uint64, round uint64, root []byte) {
				hash, result := x10StoreHistoryHeader(t, store, shard, epoch, parent+1, round, hashes[parent], root, results[parent], pcf)
				hashes = append(hashes, hash)
				results = append(results, result.BaseExecutionResult)
				raw, readErr := store.Get(headerUnit, hash)
				require.NoError(t, readErr)
				retainedBytes += len(raw)
			}
			for i := uint64(0); i < length; i++ {
				appendHeader(i, 100+i, root)
			}
			require.Greater(t, retainedBytes, budget)
			if handoff != nil {
				require.Eventually(t, func() bool { return len(handoff.persisted(hashes[length])) != 0 }, 6*time.Second, 20*time.Millisecond)
			}
			writer, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
			require.NoError(t, err)
			discardEarlyResult := func() {
				require.NoError(t, writer.RemoveFromCurrentEpoch(hashes[1]))
			}
			if mode == "incomplete" {
				discardEarlyResult()
			}

			at, selected := uint64(length), hashes[length]
			// Stub only the already-verified immutable identity capability.
			identity := &drwa.DeploymentIdentity{}
			var revision uint64
			counter := &x10HistoryReadCounter{StorageService: store, headerUnit: headerUnit}
			source := &drwaFinalityEvidence{storage: counter, marshaller: mar, hasher: hasher,
				persistedRegistryShard: new(uint32), retention: &drwaFinalityEvidenceRetention{}, windowValidity: 1,
				persistedRegistrySelect: func() (uint64, []byte, uint64) { return at, selected, revision },
				history: &nativeAcceptedHistory{shard: shard, chainID: genesis.GetChainID(), genesis: genesisRaw,
					genesisHash: genesisHash, maxBytes: budget, persisted: true, validator: validator, integrity: integrity,
					nonce: nonce, deployment: func() *drwa.DeploymentIdentity { return identity },
					registrationSettledHead: func() (uint64, []byte) { return at, selected }},
			}
			*source.persistedRegistryShard = shard
			// Every input of the readiness check is this node's own: its
			// settled selection and its stored records at that selection.
			// A refusal fails this node's block and is never public.
			requireReadinessNodeLocal := func(refusal error, msgAndArgs ...interface{}) {
				t.Helper()
				require.ErrorIs(t, refusal, drwa.ErrFinalityImport, msgAndArgs...)
				require.ErrorIs(t, refusal, vm.ErrDRWAExecution, msgAndArgs...)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal), msgAndArgs...)
			}
			originReads := 0
			detachedRoot := root
			require.NoError(t, source.BindRegistryOriginRetention(func(committedRoot []byte) (map[string]struct{}, error) {
				originReads++
				if !bytes.Equal(committedRoot, detachedRoot) {
					return nil, errors.New("unavailable synthetic detached root")
				}
				return map[string]struct{}{}, nil
			}))
			selectHeader := func(header *block.HeaderV3) {
				raw, encodeErr := mar.Marshal(header)
				require.NoError(t, encodeErr)
				at = header.GetNonce()
				selected = hasher.Compute(string(raw))
				require.NoError(t, store.Put(headerUnit, selected, raw))
				require.NoError(t, store.Put(nonceUnit, nonce.ToByteSlice(at), selected))
			}
			selectedChild := func(lastResult *block.BaseExecutionResult) *block.HeaderV3 {
				return &block.HeaderV3{ShardID: shard, Epoch: epoch, Nonce: at + 1, Round: 200 + at,
					ChainID: genesis.GetChainID(), PrevHash: selected, SoftwareVersion: []byte("x10"),
					LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: lastResult}}
			}
			if mode == "over-budget-unmatched-results" {
				// Delayed carries for distinct earlier origins consume live
				// pending evidence faster than the backward walk resolves it.
				for i := uint64(2); i <= length; i++ {
					if i > length/2 {
						carry := results[i-length/2]
						header := selectedChild(carry)
						require.NoError(t, header.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{
							&block.ExecutionResult{BaseExecutionResult: carry},
						}))
						selectHeader(header)
					}
				}
				err = source.RegistrySettlementReady()
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Zero(t, originReads)
				require.Positive(t, counter.headers)
				require.Less(t, counter.headers, length/2)
				return
			}
			if mode == "oversized-header" {
				header := selectedChild(results[length-1])
				header.LeaderSignature = bytes.Repeat([]byte{0xaa}, budget)
				selectHeader(header)
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
				require.Zero(t, originReads)
				return
			}
			if mode == "incomplete" {
				err = source.RegistrySettlementReady()
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.GreaterOrEqual(t, counter.headers, length, "reach the missing early result beyond the former whole-prefix limit")
				require.Zero(t, originReads)
				encoded, encodeErr := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: results[1]})
				require.NoError(t, encodeErr)
				require.NoError(t, writer.PutInEpoch(hashes[1], encoded, epoch))
				require.NoError(t, source.RegistrySettlementReady(), "missing history is retried after native storage catches up")
				return
			}
			require.NoError(t, source.RegistrySettlementReady(), "a complete authenticated prefix may exceed the live byte budget")
			firstReads := counter.headers
			require.GreaterOrEqual(t, firstReads, length)
			replies := make(chan error, 5)
			for range cap(replies) {
				go func() { replies <- source.RegistrySettlementReady() }()
			}
			for range cap(replies) {
				require.NoError(t, <-replies)
			}
			require.LessOrEqual(t, counter.headers-firstReads, 5, "unchanged head only needs its exact header/index reread")
			require.Equal(t, 1, originReads, "the hot path does not rewalk detached registry origins")

			switch mode {
			case "complete":
				appendHeader(length, 200, root)
				appendHeader(length+1, 201, root)
				at, selected = length+2, hashes[length+2]
				firstReads = counter.headers
				require.NoError(t, source.RegistrySettlementReady())
				require.LessOrEqual(t, counter.headers-firstReads, 6, "extension verifies only the newly selected suffix")
			case "same-result":
				selectHeader(selectedChild(results[length-1]))
				require.NoError(t, source.RegistrySettlementReady())
				require.Equal(t, 1, originReads, "an unchanged authenticated detached root can reuse its snapshot")
			case "bad-cached-summary":
				result := *results[length-1]
				result.RootHash = hasher.Compute("unrelated synthetic result")
				selectHeader(selectedChild(&result))
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
			case "duplicate-carry":
				header := selectedChild(results[length])
				require.NoError(t, header.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{
					&block.ExecutionResult{BaseExecutionResult: results[length-1]},
					&block.ExecutionResult{BaseExecutionResult: results[length]},
				}))
				selectHeader(header)
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport,
					"a new carrier cannot repeat a result already checked in the cached prefix")
			case "invalid-summary":
				parentAt, parent := at, bytes.Clone(selected)
				selectHeader(selectedChild(nil))
				// The selected encoded header has no base result. The header is
				// the one this node's settled selection names, read from this
				// node's store: a validator whose selection has not reached it
				// is ready on the same chain (below), so the refusal is not
				// decided by committed state and the transaction alone. It is
				// this node's readiness fault, as the same check of every
				// stored header below the head (persistedRegistryWalkFault).
				refusal := source.RegistrySettlementReady()
				requireReadinessNodeLocal(refusal, "a refusal at this node's own selection is never public")
				require.Equal(t, 1, originReads)
				at, selected = parentAt, parent
				require.NoError(t, source.RegistrySettlementReady(), "the same chain at the earlier selection is ready")
			case "unexpected-window-header":
				_, _, err = source.registryWindowSnapshot(nil, selected)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				child := selectedChild(results[length-1])
				_, _, err = source.registryWindowSnapshot(child, selected)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				oldSelected := bytes.Clone(selected)
				raw, readErr := store.Get(headerUnit, oldSelected)
				require.NoError(t, readErr)
				old := &block.HeaderV3{}
				require.NoError(t, mar.Unmarshal(old, raw))
				selectHeader(child)
				_, _, err = source.registryWindowSnapshot(old, oldSelected)
				require.ErrorIs(t, err, drwa.ErrFinalityImport, "retention must use the current selector")
				require.NoError(t, source.RegistrySettlementReady())
			case "regressed-result":
				selectHeader(selectedChild(results[length-2]))
				firstReads = counter.headers
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
				require.GreaterOrEqual(t, counter.headers-firstReads, length, "an older result cannot reuse the previous execution frontier")
			case "pruned-writer", "removed-writer":
				if mode == "pruned-writer" {
					writerEpochAction.EpochStartAction(&block.MetaBlock{Epoch: epoch + 1})
					require.NoError(t, source.RegistrySettlementReady(), "a forward epoch with retained writers remains usable")
					writerEpochAction.EpochStartAction(&block.MetaBlock{Epoch: epoch + 2})
					writer.ClearCache()
				} else {
					discardEarlyResult()
				}
				_, err = writer.GetFromEpoch(hashes[1], epoch)
				require.Error(t, err, "the exact old writer must be unavailable in the native store")
				warm := source.RegistrySettlementReady()
				source.persistedRegistryProof = nil
				cold := source.RegistrySettlementReady()
				require.ErrorIs(t, cold, drwa.ErrFinalityImport, "cold verification must detect the unavailable old writer")
				require.ErrorIs(t, warm, drwa.ErrFinalityImport, "warm verification must detect the same unavailable writer")
				require.ErrorIs(t, warm, vm.ErrDRWAExecution)
			case "serial-background-delete":
				handoff.key, handoff.oldValue = hashes[1], handoff.persisted(hashes[1])
				require.NotEmpty(t, handoff.oldValue)
				discardEarlyResult()
				handoff.exposeOld = true
				duringHandoff := source.RegistrySettlementReady()
				require.Eventually(t, func() bool { return handoff.persisted(hashes[1]) == nil }, 6*time.Second, 20*time.Millisecond,
					"the actual serial database must complete its timer deletion")
				handoff.exposeOld = false
				warm := source.RegistrySettlementReady()
				source.persistedRegistryProof = nil
				cold := source.RegistrySettlementReady()
				require.ErrorIs(t, cold, drwa.ErrFinalityImport)
				require.ErrorIs(t, warm, drwa.ErrFinalityImport, "a completed timer deletion must invalidate warm readiness")
				require.ErrorIs(t, duringHandoff, drwa.ErrFinalityImport, "an issued removal must prevent a replacement proof")
			case "rotation-during-read":
				counter.beforeGet = func() {
					counter.beforeGet = nil
					writerEpochAction.EpochStartAction(&block.MetaBlock{Epoch: epoch + 1})
				}
				requireReadinessNodeLocal(source.RegistrySettlementReady(), "a revision change during a warm check requires a retry")
				require.NoError(t, source.RegistrySettlementReady(), "retained records can be reverified after rotation")
			case "swapped-writer":
				replacement, _ := x10EvidenceWriterStorer(t, t.TempDir(), epoch, nil)
				t.Cleanup(func() { require.NoError(t, writer.Close()) })
				store.AddStorer(dataRetriever.ExecutionResultsUnit, replacement)
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport, "a different storer cannot reuse the former writer proof")
			case "malformed-carry":
				header := selectedChild(results[length])
				bad := *results[length]
				bad.HeaderNonce = at + 1
				require.NoError(t, header.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{
					&block.ExecutionResult{BaseExecutionResult: &bad},
				}))
				selectHeader(header)
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
			case "selector-replaced":
				// The revisioned selector names another header at the height
				// the settled head named a moment earlier: two reads of this
				// node's own fork-detector selection disagree.
				other := hasher.Compute("SYNTHETIC replacement at the same height")
				source.persistedRegistrySelect = func() (uint64, []byte, uint64) { return at, other, revision }
				requireReadinessNodeLocal(source.RegistrySettlementReady(), "this node's two selection reads disagree")
			case "selector-reset-lower":
				// A revision reset moves this node's selector below the settled
				// head it read (errRegistrySnapshotNotCurrent, transient).
				source.persistedRegistrySelect = func() (uint64, []byte, uint64) { return at - 1, hashes[length-1], revision + 1 }
				refusal := source.RegistrySettlementReady()
				require.ErrorIs(t, refusal, errRegistrySnapshotNotCurrent)
				requireReadinessNodeLocal(refusal, "a snapshot not at this node's current selection")
			case "reset":
				revision++
				discardEarlyResult()
				requireReadinessNodeLocal(source.RegistrySettlementReady(), "a reset invalidates the old proof even if the selector returns to the same head")
			case "closed-identity":
				verified := identity
				identity = nil
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
				require.Equal(t, 1, originReads)
				identity = verified
				discardEarlyResult()
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
			case "bad-head-index":
				require.NoError(t, store.Put(nonceUnit, nonce.ToByteSlice(at), hashes[length-1]))
				requireReadinessNodeLocal(source.RegistrySettlementReady(), "the cached head still requires the exact native nonce index")
				// The snapshot itself (also read by the window path) classes
				// this node's nonce index naming another record at its source.
				_, _, err = source.persistedRegistryWindowSnapshot(at, selected)
				requireReadinessNodeLocal(err, "this node's own head nonce index is its stored record")
			case "unavailable-detached-root":
				alternate := hasher.Compute("different synthetic detached root")
				results[length].RootHash = alternate
				encoded, encodeErr := mar.Marshal(&block.ExecutionResult{BaseExecutionResult: results[length]})
				require.NoError(t, encodeErr)
				require.NoError(t, writer.PutInEpoch(hashes[length], encoded, epoch))
				appendHeader(length, 200, alternate)
				at, selected = length+1, hashes[length+1]
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
				require.Equal(t, 2, originReads, "a changed root requires a detached read")
				detachedRoot = alternate
				require.NoError(t, source.RegistrySettlementReady())
			case "higher-reorg":
				alternateParent, alternateResult := x10StoreHistoryHeader(t, store, shard, epoch, length, 200,
					hashes[length-1], root, results[length-1], pcf)
				selected, _ = x10StoreHistoryHeader(t, store, shard, epoch, length+1, 201, alternateParent, root, alternateResult.BaseExecutionResult, pcf)
				at = length + 1
				discardEarlyResult()
				firstReads = counter.headers
				require.ErrorIs(t, source.RegistrySettlementReady(), drwa.ErrFinalityImport)
				require.GreaterOrEqual(t, counter.headers-firstReads, length, "a higher competing branch still needs its own full proof")
			case "reorg":
				appendHeader(length-1, 200, root)
				selected = hashes[length+1]
				discardEarlyResult()
				requireReadinessNodeLocal(source.RegistrySettlementReady())
			case "rollback":
				at, selected = length-1, hashes[length-1]
				discardEarlyResult()
				requireReadinessNodeLocal(source.RegistrySettlementReady())
				at, selected = length, hashes[length]
				requireReadinessNodeLocal(source.RegistrySettlementReady(), "the pre-rollback snapshot was invalidated")
			}
		})
	}
}

func TestX10PersistedWriterViewRequiresNativeAvailabilityAuthority(t *testing.T) {
	store := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	source := &drwaFinalityEvidence{storage: store}
	_, err := source.persistedRegistryWriterView()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)

	type legacyWriter struct{ storage.Storer }
	writer, _ := qualEvidenceNativeStorer(t, t.TempDir(), dataRetriever.ExecutionResultsUnit, 0)
	store.AddStorer(dataRetriever.ExecutionResultsUnit, &legacyWriter{Storer: writer})
	_, err = source.persistedRegistryWriterView()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
}
