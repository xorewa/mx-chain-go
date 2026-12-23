package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Coordinator ruling on FINAL_REVIEW N-2, factory side: the INITIAL cursor,
// its spill and the release observation read this node's own storage and
// process. Their node-local causes are vm.ErrDRWAExecution with the cause
// kept; causes decided by committed data keep the refusal class exactly.

func requireClaudeFactoryNodeLocal(t *testing.T, err error, cause error) {
	t.Helper()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, cause, "the cause is kept")
}

func requireClaudeFactoryDeterministic(t *testing.T, err error, expected error) {
	t.Helper()
	require.Equal(t, expected, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
}

var errClaudeFactoryStore = errors.New("SYNTHETIC: this node's store is unavailable")

// Split F-2: the INITIAL cursor checkpoint store.
func TestQualClaudeN2FactoryCauseCursorStore(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 8192, true)
	require.NoError(t, err)
	evidence := &drwaFinalityEvidence{hasher: hasher, retention: retention}
	cursor := &initialNativeHistoryCursor{Version: 1, Mode: initialNativeCanonical,
		Binding: hasher.Compute("binding"), Next: hasher.Compute("next"), CarriedDigest: hasher.Compute("carried")}
	require.NoError(t, evidence.saveInitialNativeCursor(cursor))
	key := initialNativeCursorStoreKey(initialNativeCanonical)
	original, err := retention.store.Get(key)
	require.NoError(t, err)

	require.NoError(t, retention.store.Put(key, []byte("not a cursor")))
	_, err = evidence.loadInitialNativeCursor()
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	require.NoError(t, retention.store.Put(key, original))

	store := retention.store
	retention.store = &x64R50PendingStoreFault{Storer: store, failure: errClaudeFactoryStore}
	_, err = evidence.loadInitialNativeCursor()
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	err = evidence.saveInitialNativeCursor(cursor)
	requireClaudeFactoryNodeLocal(t, err, errClaudeFactoryStore)
	retention.store = store

	// Deterministic: a checkpoint over its fixed size bound.
	large := *cursor
	large.Next = bytes.Repeat([]byte{7}, evidence.initialNativeCursorMaxBytes()+1)
	requireClaudeFactoryDeterministic(t, evidence.saveInitialNativeCursor(&large), drwa.ErrFinalityImport)
}

// Split F-3: the INITIAL pending-result spill.
func TestQualClaudeN2FactoryCausePendingSpill(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 8192, true)
	require.NoError(t, err)
	evidence := &drwaFinalityEvidence{hasher: hasher, retention: retention}
	cursor := &initialNativeHistoryCursor{Mode: initialNativeState, Binding: hasher.Compute("binding")}
	target, carrier := hasher.Compute("target"), hasher.Compute("carrier")

	store := retention.store
	retention.store = &x64R50PendingStoreFault{Storer: store, failure: errClaudeFactoryStore}
	requireClaudeFactoryNodeLocal(t, evidence.writeInitialNativePending(cursor, target, carrier), errClaudeFactoryStore)
	_, err = evidence.readInitialNativePending(cursor, target)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	requireClaudeFactoryNodeLocal(t, evidence.removeInitialNativePending(cursor, target), errClaudeFactoryStore)
	retention.store = store

	require.NoError(t, store.Put(initialNativePendingKey(cursor, target), []byte{1}))
	_, err = evidence.readInitialNativePending(cursor, target)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)

	// Deterministic: a malformed locator request.
	requireClaudeFactoryDeterministic(t, evidence.writeInitialNativePending(cursor, target[:1], carrier), drwa.ErrFinalityImport)
}

// Split F-1: the cursor's native storage reads, at the source helpers.
func TestQualClaudeN2FactoryCauseCursorStorageReads(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	nonce := converter.NewBigEndianConverter()
	chain := dataRetriever.NewChainStorer()
	shard := uint32(0)
	chain.AddStorer(dataRetriever.GetHeadersDataUnit(shard), testscommon.CreateMemUnit())
	chain.AddStorer(dataRetriever.GetHdrNonceHashDataUnit(shard), testscommon.CreateMemUnit())
	evidence := &drwaFinalityEvidence{storage: chain, marshaller: mar, hasher: hasher}
	h := &nativeAcceptedHistory{shard: shard, nonce: nonce}
	header := &block.HeaderV3{ShardID: shard, Nonce: 4, Round: 4, PrevHash: hasher.Compute("parent"), RandSeed: []byte{5},
		ChainID: []byte("unit-chain"), SoftwareVersion: []byte("fixture"), LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	digest := hasher.Compute(string(raw))
	read := func(mode selectedHistoryFaultMode, budget int) error {
		remaining := budget
		_, e := evidence.readCanonicalStoredHeader(h, digest, &remaining, mode)
		return e
	}

	// This node no longer holds the committed record.
	requireClaudeFactoryNodeLocal(t, read(selectedHistoryInitialCursor, 8192), drwa.ErrFinalityImport)
	requireClaudeFactoryDeterministic(t, read(selectedHistoryRefusal, 8192), drwa.ErrFinalityImport)
	// This node holds bytes that are not the committed record.
	require.NoError(t, chain.Put(dataRetriever.GetHeadersDataUnit(shard), digest, append(bytes.Clone(raw), 0)))
	requireClaudeFactoryNodeLocal(t, read(selectedHistoryInitialCursor, 8192), drwa.ErrFinalityImport)
	requireClaudeFactoryDeterministic(t, read(selectedHistoryRefusal, 8192), drwa.ErrFinalityImport)
	// This node's nonce index does not name the record.
	require.NoError(t, chain.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
	require.NoError(t, chain.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), nonce.ToByteSlice(header.Nonce), hasher.Compute("other")))
	requireClaudeFactoryNodeLocal(t, read(selectedHistoryInitialCursor, 8192), drwa.ErrFinalityImport)
	require.NoError(t, chain.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), nonce.ToByteSlice(header.Nonce), digest))
	require.NoError(t, read(selectedHistoryInitialCursor, 8192))
	// Deterministic: an authenticated committed record over the fixed bound.
	requireClaudeFactoryDeterministic(t, read(selectedHistoryInitialCursor, len(raw)), drwa.ErrFinalityImport)

	// This node's execution-result writer unit is unavailable.
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: digest, RootHash: hasher.Compute("root")}}
	_, err = evidence.readSelectedNativeResult(digest, 0, result, 8192, selectedHistoryInitialCursor)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	_, err = evidence.readSelectedNativeResult(digest, 0, result, 8192, selectedHistoryRefusal)
	requireClaudeFactoryDeterministic(t, err, drwa.ErrFinalityImport)
}

// Split F-6: the original executed-release observation of this node.
func TestQualClaudeN2FactoryCauseExecutedRelease(t *testing.T) {
	available := false
	evidence := &drwaFinalityEvidence{history: &nativeAcceptedHistory{}, executedRelease: func() bool { return available }}
	err := evidence.VerifyNativeInitialExecutedRelease(drwa.NativeInitialPlaneBinding{})
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	// Lane J2, old -> new: was deterministic. The only production
	// construction always wires the release owner (newDRWAFinalityImport), so
	// "no release owner wired at all" is this node's construction: S4,
	// vm.DRWAConfigFault, node-local with ErrFinalityImport kept.
	evidence.executedRelease = nil
	unwired := evidence.VerifyNativeInitialExecutedRelease(drwa.NativeInitialPlaneBinding{})
	requireClaudeFactoryNodeLocal(t, unwired, drwa.ErrFinalityImport)
	require.Contains(t, unwired.Error(), "DRWA node configuration: INITIAL executed-release owner not installed")
}

// SYNTHETIC TEST-ONLY: this node no longer holds one stored record.
type claudeN2MissingRecord struct {
	dataRetriever.StorageService
	unit dataRetriever.UnitType
	key  []byte
}

func (s *claudeN2MissingRecord) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if unit == s.unit && bytes.Equal(key, s.key) {
		return nil, storage.ErrKeyNotFound
	}
	return s.StorageService.Get(unit, key)
}

func (s *claudeN2MissingRecord) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	storer, err := s.StorageService.GetStorer(unit)
	if err != nil || unit != s.unit {
		return storer, err
	}
	return &claudeN2MissingStored{Storer: storer, key: s.key}, nil
}

type claudeN2MissingStored struct {
	storage.Storer
	key []byte
}

func (s *claudeN2MissingStored) GetFromEpoch(key []byte, epoch uint32) ([]byte, error) {
	if bytes.Equal(key, s.key) {
		return nil, storage.ErrKeyNotFound
	}
	return s.Storer.GetFromEpoch(key, epoch)
}

type claudeN2CursorFixture struct {
	source     *drwaFinalityEvidence
	binding    drwa.NativeInitialPlaneBinding
	storage    dataRetriever.StorageService
	shard      uint32
	chain      nativeAcceptedHistoryChain
	prior      data.HeaderHandler
	priorHash  []byte
	result     data.BaseExecutionResultHandler
	root       []byte
	firstHash  []byte
	results    storage.Storer
	newHeader  func(uint64, data.HeaderHandler, []byte) data.HeaderHandler
	store      func(data.HeaderHandler) []byte
	makeResult func(data.HeaderHandler, []byte, []byte) data.BaseExecutionResultHandler
	mar        marshal.Marshalizer
	hash       hashing.Hasher
}

// Splits F-1, F-2, F-4 and F-5 through the actual resumable cursor of the
// selected native history fixture (nativeAcceptedHistorySelectedPath).
func claudeN2InitialCursorCauses(t *testing.T, x claudeN2CursorFixture) {
	source := x.source
	pins, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), x.hash.Size(), 20, 8192, true)
	require.NoError(t, err)
	originalRetention, originalStorage := source.retention, source.storage
	source.retention, source.initialNativeCursor = pins, nil
	defer func() {
		x.chain.SetLastExecutionInfo(x.prior, x.result)
		source.retention, source.storage, source.initialNativeCursor = originalRetention, originalStorage, nil
	}()
	fresh := func() {
		source.initialNativeCursor = nil
		require.NoError(t, pins.store.Remove(initialNativeCursorStoreKey(initialNativeCanonical)))
		require.NoError(t, pins.store.Remove(initialNativeCursorStoreKey(initialNativeState)))
	}
	require.NoError(t, source.verifySelectedNativeHistoryFullDepth(x.binding), "positive control")

	// F-1: this node no longer holds a selected header.
	fresh()
	source.storage = &claudeN2MissingRecord{StorageService: originalStorage,
		unit: dataRetriever.GetHeadersDataUnit(x.shard), key: x.firstHash}
	err = source.verifySelectedNativeHistoryFullDepth(x.binding)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending, "a genuine storage fault is not pending work")
	// F-1: this node no longer holds a committed execution result.
	fresh()
	source.storage = &claudeN2MissingRecord{StorageService: originalStorage,
		unit: dataRetriever.ExecutionResultsUnit, key: x.firstHash}
	err = source.VerifyNativeInitialSelectedState(x.binding, func([]byte, bool) error { return nil })
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	source.storage = originalStorage
	// Deterministic: a cursor cannot bridge an invalid native header link.
	fresh()
	require.ErrorIs(t, source.resumeInitialNativeHistory(x.binding, initialNativeCanonical, nil, nil), drwa.ErrInitialHistoryIncomplete)
	source.initialNativeCursor.child = &block.HeaderV3{Nonce: 99, PrevHash: x.hash.Compute("wrong native ancestor")}
	requireClaudeFactoryDeterministic(t, source.resumeInitialNativeHistory(x.binding, initialNativeCanonical, nil, nil), drwa.ErrFinalityImport)

	// Task 4: the selected parent observed from this node's live chain no
	// longer matches the binding observed in this invocation: node-local in
	// the cursor, the refusal elsewhere.
	stale := x.binding
	stale.Root = x.hash.Compute("another selected root")
	_, _, err = source.readSelectedNativeHistoryParent(source.history, stale, selectedHistoryInitialCursor)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	_, _, err = source.readSelectedNativeHistoryParent(source.history, stale, selectedHistoryRefusal)
	requireClaudeFactoryDeterministic(t, err, drwa.ErrFinalityImport)

	// F-2: the replay disagrees with this node's own saved checkpoint.
	fresh()
	require.NoError(t, source.verifySelectedNativeHistoryFullDepth(x.binding))
	key := initialNativeCursorStoreKey(initialNativeCanonical)
	raw, err := pins.store.Get(key)
	require.NoError(t, err)
	var saved initialNativeHistoryCursor
	require.NoError(t, json.Unmarshal(raw, &saved))
	// Lane J2, old -> new: the tampered record was the completed one. A
	// completed record of a checkpointed walk is no longer replayed (the
	// checkpoint it wrote is spliced on, and its replay walked pruned history
	// to genesis, OQ-1 (B)); the F-2 property belongs to progress records,
	// which are replayed and confirmed. The record is made an unfinished one
	// ending at the predecessor's parent, with the same tampered count.
	prior, _, _ := source.history.chain.GetLastExecutedBlockHeaderAndInfo()
	require.True(t, saved.Completed)
	saved.Completed, saved.Next = false, bytes.Clone(prior.GetPrevHash())
	saved.PendingCount++
	saved.Digest, err = source.initialNativeCursorDigest(&saved)
	require.NoError(t, err)
	raw, err = json.Marshal(&saved)
	require.NoError(t, err)
	require.NoError(t, pins.store.Put(key, raw))
	source.initialNativeCursor = nil
	requireClaudeFactoryNodeLocal(t, source.verifySelectedNativeHistoryFullDepth(x.binding), drwa.ErrFinalityImport)

	// F-5: this node's persisted registry settlement is not ready.
	fresh()
	persisted, settled := source.history.persisted, source.persistedRegistryShard
	shard := x.shard
	source.history.persisted, source.persistedRegistryShard = true, &shard
	err = source.verifySelectedNativeHistoryFullDepth(x.binding)
	source.history.persisted, source.persistedRegistryShard = persisted, settled
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	// F-5: this node's identity record is unavailable.
	fresh()
	deployment := source.history.deployment
	source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
	err = source.verifySelectedNativeHistoryFullDepth(x.binding)
	source.history.deployment = deployment
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
	// Deterministic: another network domain is not this accepted genesis.
	fresh()
	other := x.binding
	other.Domain = x.hash.Compute("another domain")
	requireClaudeFactoryDeterministic(t, source.verifySelectedNativeHistoryFullDepth(other), drwa.ErrFinalityImport)

	// F-4: one invocation cannot finish a long selected prefix from this
	// node's cursor: node-local, the retryable sentinel kept.
	fresh()
	parent, parentHash := x.prior, bytes.Clone(x.priorHash)
	for n := uint64(3); n < 24; n++ {
		next := x.newHeader(n, parent, parentHash)
		parentHash = x.store(next)
		parent = next
	}
	deepResult := x.makeResult(parent, parentHash, x.root)
	deepRaw, err := x.mar.Marshal(deepResult)
	require.NoError(t, err)
	require.NoError(t, x.results.PutInEpoch(parentHash, deepRaw, 0))
	x.chain.SetLastExecutionInfo(parent, deepResult)
	deep := x.binding
	deep.Predecessor = bytes.Clone(parentHash)
	err = source.verifySelectedNativeHistoryFullDepth(deep)
	requireClaudeFactoryNodeLocal(t, err, drwa.ErrInitialHistoryIncomplete)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending, "lagging cursor work is pending: retried, never latched")
	for attempt := 0; attempt < 8 && err != nil; attempt++ {
		err = source.verifySelectedNativeHistoryFullDepth(deep)
	}
	require.NoError(t, err, "the retry resumes this node's progress and completes")

	// Task 3, the plane's composite scope across failed block attempts: each
	// attempt is Begin, the cursor read, End(incomplete) as in
	// verifyNativeInitialPlane's defer; the V3 revert path touches none of
	// this owner's state. The lagging cursor completes, never latched.
	fresh()
	attempts := 0
	for ; attempts < 8; attempts++ {
		require.NoError(t, source.BeginNativeInitialComposite(deep))
		err = source.verifySelectedNativeHistoryFullDepth(deep)
		source.EndNativeInitialComposite(errors.Is(err, drwa.ErrInitialHistoryIncomplete))
		if err == nil {
			break
		}
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	}
	require.NoError(t, err)
	require.GreaterOrEqual(t, attempts, 2, "the composite needed several block attempts")
}

// N-2 follow-up: the selected-meta replay is pending only while it lags; a
// genuine refusal of the replay is not pending. Called from the selected
// replay fixture (c2jCanonicalInitialPredecessorFixture).
func claudeN2SelectedMetaPending(t *testing.T, source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding, expected []byte) {
	oldLimit := source.history.maxBytes
	source.history.maxBytes = 900
	source.selectedMetaReplay, source.selectedMetaNeedsResume = nil, false
	jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
	defer func() {
		source.history.maxBytes = oldLimit
		source.selectedMetaReplay, source.selectedMetaNeedsResume = nil, false
	}()
	var actual []byte
	var err error
	pending := 0
	for attempt := 0; attempt < 16; attempt++ {
		actual, _, err = source.selectedMetaPredecessor(binding)
		if err == nil {
			break
		}
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		pending++
	}
	require.NoError(t, err, "the retry resumes this node's replay and completes")
	require.Equal(t, expected, actual)
	require.GreaterOrEqual(t, pending, 2, "the one-read miss and at least one resumed step were pending")

	// Genuine refusal: a changed selected parent discards branch-local progress
	// (lane J: without a forward checkpoint to extend from).
	jDropSelectedMetaCheckpoints(source)
	source.selectedMetaReplay = &selectedMetaReplayCursor{Target: source.hasher.Compute("other selected parent")}
	source.selectedMetaNeedsResume = true
	_, _, err = source.selectedMetaPredecessor(binding)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
}

func claudeN2FunctionUses(t *testing.T, dirs []string, selectors ...string) map[string]int {
	t.Helper()
	wanted := map[string]bool{}
	for _, name := range selectors {
		wanted[name] = true
	}
	uses := map[string]int{}
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			src, err := os.ReadFile(name)
			require.NoError(t, err)
			f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
			require.NoError(t, err)
			for _, decl := range f.Decls {
				key := name + ":<package>"
				if fd, ok := decl.(*ast.FuncDecl); ok {
					key = name + ":" + fd.Name.Name
					if fd.Recv != nil && len(fd.Recv.List) == 1 {
						recv := fd.Recv.List[0].Type
						if star, ok := recv.(*ast.StarExpr); ok {
							recv = star.X
						}
						if id, ok := recv.(*ast.Ident); ok {
							key = name + ":" + id.Name + "." + fd.Name.Name
						}
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.SelectorExpr:
						if wanted[x.Sel.Name] {
							uses[key]++
						}
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && wanted[id.Name] {
							uses[key]++
						}
					case *ast.ValueSpec:
						for _, n := range x.Names {
							if wanted[n.Name] {
								uses[key]++
							}
						}
					}
					return true
				})
			}
		}
	}
	return uses
}

// The exact producers of vm.ErrDRWANativeWorkPending and every non-test use
// of the sentinel across the packages that produce or map it.
func TestQualClaudeN2NativeWorkPendingProducersAndConsumers(t *testing.T) {
	require.Equal(t, map[string]int{
		"drwaInitialHistoryCursor.go:drwaFinalityEvidence.meteredInitialNativeHistory": 1,
		"drwaSelectedMetaReplay.go:drwaFinalityEvidence.selectedMetaPredecessor":       1,
		"drwaSelectedMetaResume.go:drwaFinalityEvidence.resumeSelectedMetaPredecessor": 1,
		// G-2 (error class rules r2 1.2, lane I): the EXT-5 settled re-read
		// that cannot converge on this node is pending work.
		"drwaRegistryOriginRetention.go:drwaFinalityEvidence.RegistrySettlementReady": 1,
		// Lane I item 3 (sub-lane C): the registration ACK history reader's
		// finalized chain or settled head has not yet passed the held origin
		// or anchor. Its consumers keep the class (keepNodeLocalFault) and
		// the terminal observer is woken again at each writer publication.
		"drwaRegistrationAckFinalizedHistory.go:drwaFinalityEvidence.ReadFinalizedRegistrationResult": 1,
		"drwaRegistrationAckFinalizedHistory.go:registrationFinalizedHistoryStart":                    1,
		// Lane I item 3 (Y02 High 2): a writer record of the ACK walk not
		// held while the anchor's final tuple is above this node's last
		// writer publication may still be in flight (shardblock.go
		// CommitBlock writes the results after it sets the final tuple).
		"drwaRegistrationAckFinalizedHistory.go:registrationAckWriterMissClass": 1,
		// Lane I item 3 (Y02 High 1, task 1): the ACK settlement extension's
		// own writer record in the same write-order window.
		"drwaRegistrationAckRetention.go:drwaFinalityEvidence.registrationApplicationWriterReadFault": 1,
	}, claudeN2FunctionUses(t, []string{"."}, "NativeWorkPending"))
	dirs := []string{".", "../../process/drwa", "../../vm", "../../vm/process", "../../vm/systemSmartContracts",
		"../../process/block", "../../process/smartContract", "../../process/smartContract/processorV2",
		"../../process/asyncExecution"}
	// Every pending producer outside the factory map above goes through the
	// process/drwa wrapper (nativeWorkPending, the only direct caller of the
	// vm creator vm.DRWAWorkPending in these packages).
	require.Equal(t, map[string]int{
		"../../process/drwa/nativeHistoryNodeLocal.go:nativeWorkPending": 1,
		// registryRetentionOrigins.go:91-107 retries when the retained
		// certificate generation changes during its two reads.
		"../../process/drwa/registryRetentionOrigins.go:registrySettlement.retentionOriginReader": 1,
		// registryRetentionOrigins.go:149-159 retries when trie read mode
		// changes during the retained last-use traversal.
		"../../process/drwa/registryRetentionOrigins.go:registrySettlement.retentionLastUseReader": 1,
	}, claudeN2FunctionUses(t, dirs, "DRWAWorkPending"))
	require.Equal(t, map[string]int{
		"../../process/drwa/nativeHistoryNodeLocal.go:NativeWorkPending":                      1,
		"../../process/drwa/nativeInitialShardHistory.go:nativeInitialShardMetaReader.verify": 1,
		// Lane I item 3 (Y02 High 2): the ACK observer's final-tuple writer
		// record still in the writer's flight.
		"../../process/drwa/registrationAckShardApplication.go:registrationAckWriterRecordFault": 1,
		// Lane I item 3 (Y02 High 1): a transaction or result of the
		// executing block not (yet) in this node's pool; each block attempt
		// requests it again (ProcessBlockProposal RequestBlockTransactions).
		"../../process/drwa/nativeRecipientOriginal.go:recipientPoolMiss": 1,
	}, claudeN2FunctionUses(t, []string{"../../process/drwa", "../../vm", "../../vm/process", "../../vm/systemSmartContracts",
		"../../process/block", "../../process/smartContract", "../../process/smartContract/processorV2",
		"../../process/asyncExecution"}, "NativeWorkPending", "nativeWorkPending"))
	require.Equal(t, map[string]int{
		"../../process/drwa/nativeInitialShardHistory.go:FinalityImport.verifyNativeInitialShardHistoryData": 1,
		// The ACK dual-proof join strips only the pending class marker while
		// retaining the underlying H diagnostic in a node-local result.
		"../../process/drwa/registrationAckSourceRetention.go:registrationAckPendingDiagnostic": 3,
		"../../vm/drwaExecution.go:<package>":                                                   1,
		"../../vm/systemSmartContracts/drwaPublicCall.go:vmContext.retainDRWAExecutionError":    1,
		"../../process/block/baseProcess.go:baseProcessor.drwaVMExecutionError":                 1,
		"drwaNativeWindowRetention.go:drwaFinalityEvidence.AdvanceNativeWindow":                 1,
		"drwaNativeWindowRetention.go:drwaFinalityEvidence.advanceNativeWindow":                 1,
		"drwaNativeWindowSeparateRetention.go:drwaFinalityEvidence.advanceSeparateNativeWindow": 2,
		"drwaRegistryOriginRetention.go:drwaFinalityEvidence.RegistrySettlementReady":           1,
		// C9 round 2: a pending persisted snapshot read is not an unknown
		// registry disposition; it keeps its deferral, never a withheld hold.
		"drwaRegistryOriginRetention.go:drwaFinalityEvidence.registryOriginsUnknown": 1,
		// Error classes steps 1-2: the producer (nativeWorkPending) and the
		// N-1 composition (nodeLocalFault, keepNodeLocalFault) are thin
		// wrappers of vm.DRWAWorkPending, vm.ClassOfDRWAError and
		// vm.DRWAKeepClass (vm/drwaErrorClass.go), whose unqualified uses of
		// the sentinel this selector count does not see; their pending
		// exclusion is pinned by vm/drwaErrorClass_test.go.
	}, claudeN2FunctionUses(t, dirs, "ErrDRWANativeWorkPending"))
}

// Task 4: this node's persisted writer record against the committed result.
func TestQualClaudeN2FactoryCauseWriterRecord(t *testing.T) {
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	evidence := &drwaFinalityEvidence{marshaller: mar, hasher: hasher}
	digest := hasher.Compute("header")
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: digest, RootHash: hasher.Compute("root")}}
	encoded, err := mar.Marshal(result)
	require.NoError(t, err)
	stored := func(raw []byte) func([]byte, uint32) ([]byte, error) {
		return func([]byte, uint32) ([]byte, error) { return raw, nil }
	}
	size, err := evidence.compareSelectedNativeResult(stored(encoded), digest, 0, result, 8192, selectedHistoryInitialCursor)
	require.NoError(t, err)
	require.Equal(t, len(encoded), size)
	for _, raw := range [][]byte{nil, append(bytes.Clone(encoded), 0)} {
		_, err = evidence.compareSelectedNativeResult(stored(raw), digest, 0, result, 8192, selectedHistoryInitialCursor)
		requireClaudeFactoryNodeLocal(t, err, drwa.ErrFinalityImport)
		_, err = evidence.compareSelectedNativeResult(stored(raw), digest, 0, result, 8192, selectedHistoryRefusal)
		requireClaudeFactoryDeterministic(t, err, drwa.ErrFinalityImport)
	}
	// Deterministic: the committed result over the fixed bound.
	_, err = evidence.compareSelectedNativeResult(stored(encoded), digest, 0, result, len(encoded)-1, selectedHistoryInitialCursor)
	requireClaudeFactoryDeterministic(t, err, drwa.ErrFinalityImport)
}
