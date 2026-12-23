package drwa

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (Y02 High 1): the registry delta reads the executing block's
// own metablock references through the FinalityImport Source. Every honest
// node executing that block holds each referenced header and its proof, so a
// failed read is this node's own record: node-local, never the delta's public
// refusal (deliver wraps it with NewDRWAPublicError, which keeps the class,
// and processV2 resolveBuiltInFunctions fails the block on
// vm.ErrDRWAExecution). A content refusal stays public.
func TestQualLaneI3Item3RegistryDeltaReferenceReadNodeLocal(t *testing.T) {
	w, b, in := r17RegistryCoverageWorld(t)
	w.beginRegistry(b)
	root, journal := w.root(), w.store.JournalLen()
	ref := string(b.(*block.HeaderV3).MetaBlockHashes[0])
	nodeLocal := func(name string) error {
		t.Helper()
		out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
		require.Nil(t, out, name)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, name)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
		require.Equal(t, journal, w.store.JournalLen(), name)
		require.Equal(t, root, w.root(), name)
		return err
	}

	proof := w.src.proofs[ref]
	delete(w.src.proofs, ref)
	err := nodeLocal("proof not held")
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "proof not held", "the cause is kept")
	w.src.proofs[ref] = proof

	header := w.src.headers[ref]
	delete(w.src.headers, ref)
	err = nodeLocal("header not held")
	require.Contains(t, vm.DRWAOriginalError(err).Error(), "header not held", "the cause is kept")
	w.src.headers[ref] = header

	cause := errors.New("SYNTHETIC: native header store I/O")
	w.src.failure = vm.DRWALocalRecordFault("synthetic native header store I/O", cause)
	err = nodeLocal("header store I/O")
	require.ErrorIs(t, err, cause)
	w.src.failure = nil

	// A deterministic refusal (the admitted evidence bound, a protocol
	// constant) stays the public refusal.
	saved := w.imp.args.RecipientEvidenceBytes
	w.imp.args.RecipientEvidenceBytes = 1
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.Nil(t, out)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	w.imp.args.RecipientEvidenceBytes = saved

	out, err = w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(b)
}

// Lane I item 3: the native payload point readers (readNativePayloads) keep
// a miss raw for their consumer. No production caller reaches them: the
// chain roots have no non-test caller in any production package. Wiring one
// fails this pin, so its consumer must then decide the miss's class.
func TestQualLaneI3Item3NativePayloadReadersHaveNoProductCaller(t *testing.T) {
	roots := map[string]bool{"readStoredNativeMetaSCRObservation": true, "ReadNativeTransactionPayloads": true,
		"readProducerNativeTransactionProjection": true}
	// The inner helpers' only production callers are the roots themselves.
	inner := map[string]map[string]bool{
		"ReadNativeSCRPayloads":                 {"readStoredNativeMetaSCRObservation": true},
		"readNativeTransactionPayloadsAtEpochs": {"ReadNativeTransactionPayloads": true, "readProducerNativeTransactionProjection": true},
		"readNativePayloads":                    {"ReadNativeSCRPayloads": true, "readNativeTransactionPayloadsAtEpochs": true},
	}
	var dirs []string
	for _, pattern := range []string{"../../process/*", "../../factory/*", "../../vm/*", "../../node", "../../cmd/*", "../../integrationTests"} {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		dirs = append(dirs, matches...)
	}
	dirs = append(dirs, ".")
	fset := token.NewFileSet()
	seenInner := map[string]int{}
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				continue
			}
			for _, decl := range file.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					var name string
					switch x := n.(type) {
					case *ast.SelectorExpr:
						name = x.Sel.Name
					case *ast.Ident:
						name = x.Name
					default:
						return true
					}
					require.False(t, roots[name], "%s: production use of %s in %s", path, name, fd.Name.Name)
					if callers, ok := inner[name]; ok {
						require.True(t, callers[fd.Name.Name], "%s: production use of %s in %s", path, name, fd.Name.Name)
						seenInner[name]++
					}
					return true
				})
			}
		}
	}
	for name := range inner {
		require.Positive(t, seenInner[name], name)
	}
}

// Lane I item 3: a native payload record read. An I/O error is this node's
// own store (node-local, cause kept); a miss of the caller's hash is
// returned unchanged for the consumer; a record that fails its digest is the
// content refusal.
func TestQualLaneI3Item3NativePayloadRecordReadClasses(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	reader := &ResultAccountReader{args: ArgsResultAccountReader{Hasher: hasher}}
	mini, payload := hasher.Compute("i3 miniblock"), hasher.Compute("i3 payload")
	io := errors.New("SYNTHETIC: native payload store I/O")
	for name, tc := range map[string]struct {
		miniErr, payloadErr error
		corrupt             bool
	}{
		"miniblock I/O": {miniErr: io}, "payload I/O": {payloadErr: io},
		"miniblock miss": {miniErr: storage.ErrKeyNotFound}, "payload miss": {payloadErr: storage.ErrKeyNotFound},
		"digest": {corrupt: true},
	} {
		source := &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			return &storageStubs.StorerStub{GetFromEpochCalled: func(key []byte, _ uint32) ([]byte, error) {
				if unit == dataRetriever.MiniBlockUnit {
					if tc.miniErr != nil {
						return nil, tc.miniErr
					}
					return []byte("i3 miniblock"), nil
				}
				if tc.payloadErr != nil {
					return nil, tc.payloadErr
				}
				if tc.corrupt {
					return []byte("another payload"), nil
				}
				require.True(t, bytes.Equal(payload, key))
				return []byte("i3 payload"), nil
			}}, nil
		}}
		_, _, err := reader.readNativePayloads(source, 1, 1, mini, payload, 1<<16, dataRetriever.TransactionUnit)
		cause := tc.miniErr
		if cause == nil {
			cause = tc.payloadErr
		}
		switch {
		case tc.corrupt:
			require.Equal(t, ErrInvalidAccountWitness, err, name)
		case errors.Is(cause, io):
			require.ErrorIs(t, err, io, name)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
		default:
			require.Equal(t, cause, err, name)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution, name)
		}
	}
}
