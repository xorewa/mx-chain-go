package processing

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C38 (R58), C39 leads L22/L25/L29/L31: in the refusal and INITIAL modes,
// readCanonicalStoredHeader (storageError at the header and nonce-index
// reads, executionError at the re-encode), readSelectedNativeResult
// (executionError at the writer unit lookup) and compareSelectedNativeResult
// (storageError at the writer read, executionError at the re-encode) return
// the bare drwa.ErrFinalityImport for a fault of this node's own store or
// codec (selectedHistoryFaultMode.executionError). These tests decide
// whether that flattening is live:
//
//   - TestQualC38RefusalModeProductionReach pins every production reference
//     to the refusal and INITIAL modes and to their entry points. The only
//     production consumer is selectedMetaPredecessorOneRead, whose only
//     caller (selectedMetaPredecessor, drwaSelectedMetaReplay.go:160-171)
//     replaces any error with pending and continues through the resumable
//     replay; readSelectedNativeHistory/verifySelectedNativeHistory,
//     selectedNativeHistoryParent, selectedNativeOriginResult(Budget) and
//     walkSelectedNativeInitialHistory have no production caller.
//   - c38RefusalModeLeadClasses drives a fault at each lead site through
//     the production entry (NativeSelectedMetaPredecessor) and pins each
//     site's class per mode. D01 is live in production and does not
//     flatten these faults: they are node-local with the cause kept.

// c38LeadStorage injects a fault of this node's own store at one unit/key
// or at the execution-result writer unit lookup or read.
type c38LeadStorage struct {
	dataRetriever.StorageService
	get       func(dataRetriever.UnitType, []byte) ([]byte, error, bool)
	getStorer func(dataRetriever.UnitType) (storage.Storer, error, bool)
	hits      int
}

func (s *c38LeadStorage) HasDRWADurableReplayHistory() bool { return false }

func (s *c38LeadStorage) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if s.get != nil {
		if value, err, handled := s.get(unit, key); handled {
			s.hits++
			return value, err
		}
	}
	return s.StorageService.Get(unit, key)
}

func (s *c38LeadStorage) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	if s.getStorer != nil {
		if storer, err, handled := s.getStorer(unit); handled {
			s.hits++
			return storer, err
		}
	}
	return s.StorageService.GetStorer(unit)
}

type c38LeadWriter struct {
	storage.Storer
	key  []byte
	hits *int
}

func (w *c38LeadWriter) GetFromEpoch(key []byte, epoch uint32) ([]byte, error) {
	if bytes.Equal(key, w.key) {
		*w.hits++
		return nil, storage.ErrDBIsClosed
	}
	return w.Storer.GetFromEpoch(key, epoch)
}

var errC38LeadCodec = errors.New("SYNTHETIC: this node's codec fails to encode")

type c38LeadMarshaller struct {
	marshal.Marshalizer
	fail func(interface{}) bool
	hits int
}

func (m *c38LeadMarshaller) Marshal(obj interface{}) ([]byte, error) {
	if m.fail(obj) {
		m.hits++
		return nil, errC38LeadCodec
	}
	return m.Marshalizer.Marshal(obj)
}

func requireC38LeadNodeLocal(t *testing.T, err error, cause error) {
	t.Helper()
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "%v", err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, cause, "the cause is kept")
}

func requireC38LeadFlattened(t *testing.T, err error) {
	t.Helper()
	require.Equal(t, drwa.ErrFinalityImport, err, "the refusal/INITIAL mode flattens this node's fault (OPEN at the reader)")
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

// c38RefusalModeLeadClasses runs inside the selected replay fixture
// (c2jCanonicalInitialPredecessorFixture), on its authenticated chain.
func c38RefusalModeLeadClasses(t *testing.T, source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding,
	store dataRetriever.StorageService, parent data.HeaderHandler, shard uint32, metaPredecessor []byte) {
	reset := func() {
		source.selectedMetaReplay, source.selectedMetaNeedsResume = nil, false
		jDropSelectedMetaCheckpoints(source)
		_ = source.retention.store.Remove([]byte(selectedMetaReplayKey))
	}
	reset()
	defer reset()
	require.Greater(t, parent.GetNonce(), uint64(1), "the walk needs a stored ancestor below the selected parent")
	grand := bytes.Clone(parent.GetPrevHash())
	grandNonce := source.history.nonce.ToByteSlice(parent.GetNonce() - 1)
	h := source.history
	result := h.chain.GetLastExecutionResult()
	require.NotNil(t, result)
	require.Equal(t, binding.Predecessor, result.GetHeaderHash())

	healthy := func(t *testing.T) {
		t.Helper()
		reset()
		_, _, err := source.selectedMetaPredecessorOneRead(binding)
		require.NoError(t, err, "control: the one-read succeeds on a healthy node")
		reset()
		actual, err := source.NativeSelectedMetaPredecessor(binding)
		require.NoError(t, err)
		require.Equal(t, metaPredecessor, actual)
		reset()
	}
	healthy(t)

	writerFault := func(s *c38LeadStorage) func(dataRetriever.UnitType) (storage.Storer, error, bool) {
		return func(unit dataRetriever.UnitType) (storage.Storer, error, bool) {
			if unit != dataRetriever.ExecutionResultsUnit {
				return nil, nil, false
			}
			writer, err := store.GetStorer(unit)
			require.NoError(t, err)
			return &c38LeadWriter{Storer: writer, key: bytes.Clone(binding.Predecessor), hits: &s.hits}, nil, true
		}
	}
	type lead struct {
		name     string
		storage  func() *c38LeadStorage
		codec    func(interface{}) bool
		cause    error
		resumeLL bool // the resumable replay reports the same cause node-local
		// codec: a re-encode of bytes this node has just decoded. Every
		// mode listed in executionError's switch (holder included) returns
		// the bare refusal for it; only D01 keeps it node-local.
		codecSite bool
	}
	leads := []lead{
		{name: "L22 header store read (readCanonicalStoredHeader :306)", cause: storage.ErrDBIsClosed, resumeLL: true,
			storage: func() *c38LeadStorage {
				return &c38LeadStorage{StorageService: store, get: func(unit dataRetriever.UnitType, key []byte) ([]byte, error, bool) {
					return nil, storage.ErrDBIsClosed, unit == dataRetriever.GetHeadersDataUnit(shard) && bytes.Equal(key, grand)
				}}
			}},
		{name: "L22 nonce index read (readCanonicalStoredHeader :339)", cause: storage.ErrDBIsClosed, resumeLL: true,
			storage: func() *c38LeadStorage {
				return &c38LeadStorage{StorageService: store, get: func(unit dataRetriever.UnitType, key []byte) ([]byte, error, bool) {
					return nil, storage.ErrDBIsClosed, unit == dataRetriever.GetHdrNonceHashDataUnit(shard) && bytes.Equal(key, grandNonce)
				}}
			}},
		{name: "L29 writer unit lookup (readSelectedNativeResult :542)", cause: storage.ErrDBIsClosed, resumeLL: true,
			storage: func() *c38LeadStorage {
				return &c38LeadStorage{StorageService: store, getStorer: func(unit dataRetriever.UnitType) (storage.Storer, error, bool) {
					return nil, storage.ErrDBIsClosed, unit == dataRetriever.ExecutionResultsUnit
				}}
			}},
		{name: "L31 writer record read (compareSelectedNativeResult :574)", cause: storage.ErrDBIsClosed, resumeLL: true,
			storage: func() *c38LeadStorage {
				s := &c38LeadStorage{StorageService: store}
				s.getStorer = writerFault(s)
				return s
			}},
		{name: "L25 header re-encode (readCanonicalStoredHeader :332)", cause: errC38LeadCodec, codecSite: true,
			codec: func(obj interface{}) bool {
				header, ok := obj.(data.HeaderHandler)
				return ok && header.GetNonce() == parent.GetNonce()-1
			}},
		{name: "L31 writer re-encode (compareSelectedNativeResult :584)", cause: errC38LeadCodec, codecSite: true,
			codec: func(obj interface{}) bool {
				candidate, ok := obj.(data.BaseExecutionResultHandler)
				return ok && bytes.Equal(candidate.GetHeaderHash(), binding.Predecessor)
			}},
	}

	for _, l := range leads {
		l := l
		t.Run("caller: "+l.name, func(t *testing.T) {
			defer reset()
			oldStorage, oldCodec := source.storage, source.marshaller
			defer func() { source.storage, source.marshaller = oldStorage, oldCodec }()
			hits := func() int { return 0 }
			if l.storage != nil {
				s := l.storage()
				source.storage = s
				hits = func() int { return s.hits }
			}
			if l.codec != nil {
				m := &c38LeadMarshaller{Marshalizer: oldCodec, fail: l.codec}
				source.marshaller = m
				hits = func() int { return m.hits }
			}
			// The refusal-mode one-read flattens this node's fault ...
			reset()
			_, _, err := source.selectedMetaPredecessorOneRead(binding)
			require.Greater(t, hits(), 0, "the fault is reached")
			requireC38LeadFlattened(t, err)
			// ... and its only caller maps every error to pending: no shared
			// outcome is decided from it, the block is retried on this node.
			reset()
			_, err = source.NativeSelectedMetaPredecessor(binding)
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err), "%v", err)
			require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			require.NotEqual(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			require.True(t, source.selectedMetaNeedsResume, "the retry continues through the resumable replay")
			// The retry goes through the resumable replay (holder mode).
			_, err = source.NativeSelectedMetaPredecessor(binding)
			require.Error(t, err)
			if l.codecSite {
				// A re-encode failure of bytes this node has just decoded is a
				// function of the value and its type (GogoProtoMarshalizer.
				// Marshal), the same on every validator: the holder mode
				// keeps its content refusal (executionError).
				requireC38LeadFlattened(t, err)
				return
			}
			// This node's store fault is never a deterministic refusal.
			require.NotEqual(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "%v", err)
			if l.resumeLL {
				requireC38LeadNodeLocal(t, err, l.cause)
			}
		})
	}
	// The same chain on a healthy store and codec is unchanged.
	healthy(t)

	t.Run("site classes per mode", func(t *testing.T) {
		defer reset()
		oldStorage, oldCodec := source.storage, source.marshaller
		defer func() { source.storage, source.marshaller = oldStorage, oldCodec }()
		readHeader := func(mode selectedHistoryFaultMode) error {
			remaining := h.maxBytes
			_, err := source.readCanonicalStoredHeader(h, grand, &remaining, mode)
			return err
		}
		readResult := func(mode selectedHistoryFaultMode) error {
			_, err := source.readSelectedNativeResult(binding.Predecessor, parent.GetEpoch(), result, h.maxBytes, mode)
			return err
		}
		flattened := []selectedHistoryFaultMode{selectedHistoryRefusal, selectedHistoryInitial}
		kept := []selectedHistoryFaultMode{selectedHistoryD01, selectedHistoryHolder}
		check := func(t *testing.T, read func(selectedHistoryFaultMode) error, cause error, codecSite bool) {
			t.Helper()
			flattened, kept := flattened, kept
			if codecSite {
				flattened = []selectedHistoryFaultMode{selectedHistoryRefusal, selectedHistoryInitial, selectedHistoryHolder}
				kept = []selectedHistoryFaultMode{selectedHistoryD01}
			}
			for _, mode := range flattened {
				requireC38LeadFlattened(t, read(mode))
			}
			for _, mode := range kept {
				requireC38LeadNodeLocal(t, read(mode), cause)
			}
			require.ErrorIs(t, read(selectedHistoryRaw), cause, "raw mode returns the reader's own error")
		}
		for _, l := range leads {
			source.storage, source.marshaller = oldStorage, oldCodec
			if l.storage != nil {
				source.storage = l.storage()
			}
			if l.codec != nil {
				source.marshaller = &c38LeadMarshaller{Marshalizer: oldCodec, fail: l.codec}
			}
			read := readHeader
			if strings.Contains(l.name, "Result") {
				read = readResult
			}
			t.Run(l.name, func(t *testing.T) { check(t, read, l.cause, l.codecSite) })
		}
		source.storage, source.marshaller = oldStorage, oldCodec
		for _, mode := range append(append([]selectedHistoryFaultMode{selectedHistoryRaw}, flattened...), kept...) {
			require.NoError(t, readHeader(mode), "control: healthy header read, mode %d", mode)
			require.NoError(t, readResult(mode), "control: healthy writer read, mode %d", mode)
		}
	})
}

// TestQualC38RefusalModeProductionReach pins where the refusal and INITIAL
// modes, and their entry points, are referenced in this package's production
// files (calls and method values). A new production consumer fails this pin
// and must classify this node's store and codec faults first.
func TestQualC38RefusalModeProductionReach(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	watched := map[string]bool{
		"selectedHistoryRefusal": true, "selectedHistoryInitial": true,
		"selectedNativeHistoryParent": true, "selectedNativeOriginResult": true, "selectedNativeOriginResultBudget": true,
		"walkSelectedNativeHistory": true, "walkSelectedNativeInitialHistory": true,
		"readSelectedNativeHistory": true, "verifySelectedNativeHistory": true,
		"selectedMetaPredecessorOneRead": true,
	}
	refs := make(map[string]map[string]bool)
	fset := token.NewFileSet()
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, parseErr)
		files++
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				var used string
				switch v := n.(type) {
				case *ast.SelectorExpr:
					used = v.Sel.Name
				case *ast.Ident:
					used = v.Name
				}
				if watched[used] {
					if refs[used] == nil {
						refs[used] = make(map[string]bool)
					}
					refs[used][fn.Name.Name] = true
				}
				return true
			})
		}
	}
	require.Greater(t, files, 90, "the production files of this package were parsed")
	got := make(map[string][]string)
	for used, users := range refs {
		for user := range users {
			got[used] = append(got[used], user)
		}
		sort.Strings(got[used])
	}
	require.Equal(t, map[string][]string{
		// executionError's switch; the three refusal-mode entry points.
		"selectedHistoryRefusal": {"executionError", "selectedNativeHistoryParent", "selectedNativeOriginResultBudget", "walkSelectedNativeHistory"},
		// executionError's switch, the INITIAL replay fallback and walk
		// budget comparisons; the one INITIAL-mode entry point.
		"selectedHistoryInitial": {"executionError", "readSelectedNativeHistoryWalk", "readSelectedNativeResult", "walkSelectedNativeInitialHistory"},
		// The only production consumers of the refusal-mode walk.
		"walkSelectedNativeHistory":        {"readSelectedNativeHistory", "selectedMetaPredecessorOneRead"},
		"readSelectedNativeHistory":        {"verifySelectedNativeHistory"},
		"selectedNativeOriginResultBudget": {"selectedNativeOriginResult"},
		// Its only caller maps every error to pending (drwaSelectedMetaReplay.go:160-171).
		"selectedMetaPredecessorOneRead": {"selectedMetaPredecessor"},
		// No production reference: verifySelectedNativeHistory,
		// selectedNativeHistoryParent, selectedNativeOriginResult,
		// walkSelectedNativeInitialHistory.
	}, got)
}
