package drwa

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// laneI3Item3Account answers RetrieveValue with a fixed value or error.
type laneI3Item3Account struct {
	state.UserAccountHandler
	value, root []byte
	err         error
}

func (a *laneI3Item3Account) RetrieveValue([]byte) ([]byte, uint32, error) { return a.value, 0, a.err }

func (a *laneI3Item3Account) GetRootHash() []byte { return a.root }

// laneI3Item3Tracker is the same answer as a data trie tracker.
type laneI3Item3Tracker struct {
	state.DataTrieTracker
	value []byte
	err   error
}

func (a *laneI3Item3Tracker) RetrieveValue([]byte) ([]byte, uint32, error) { return a.value, 0, a.err }

// Y02 High 1, the trie family: a split site classes the store error first
// (keepNodeLocalFault) and then refuses the content. A missing trie node of
// this node's state is node-local; any other trie error and a content
// mismatch are the site's public refusal; pending work keeps its class.
func TestQualLaneI3Item3TrieSplitClasses(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("k"), errors.New("SYNTHETIC: node not in storage"), "labelled synthetic store")
	for name, read := range map[string]func(value []byte, err error) error{
		"rootNativeValue": func(value []byte, err error) error {
			return rootNativeValue(&laneI3Item3Account{value: value, root: []byte("root"), err: err}, []byte("k"), []byte("v"))
		},
		"rootNativeTrieValue": func(value []byte, err error) error {
			return rootNativeTrieValue(&laneI3Item3Tracker{value: value, err: err}, []byte("k"), []byte("v"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, read([]byte("v"), nil), "control")

			fault := read(nil, missing)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
			require.ErrorIs(t, fault, vm.ErrDRWAExecution)
			require.True(t, core.IsGetNodeFromDBError(fault), "the store cause is kept")
			require.NotErrorIs(t, fault, ErrRootEffectivity)

			for refusal, err := range map[string]error{
				"content mismatch":      read([]byte("other"), nil),
				"non-evidence trie err": read(nil, errors.New("SYNTHETIC: undecodable committed node")),
			} {
				require.ErrorIs(t, err, ErrRootEffectivity, refusal)
				require.NotErrorIs(t, err, vm.ErrDRWAExecution, refusal)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), refusal)
			}

			pending := read(nil, vm.DRWAWorkPending(errors.New("SYNTHETIC: cursor behind")))
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(pending))
		})
	}
}

// Y02 High 1, the storer family: this node's own original transaction
// record. The unit is configuration, a read fault or a miss is this node's
// record fault, a bound or digest failure of the held bytes is the public
// refusal. A store read is never pending here: the record was written when
// this node executed the original.
func TestQualLaneI3Item3DirectFTOriginalRecordClasses(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	source := nativeValidation.NativeValidationSource{Hasher: hasher, ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}}
	hash := hasher.Compute("original")
	read := func(unitErr error, raw []byte, readErr error) error {
		storer := &storageStubs.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) { return raw, readErr }}
		store := &storageStubs.ChainStorerStub{GetStorerCalled: func(dataRetriever.UnitType) (storage.Storer, error) {
			return storer, unitErr
		}}
		_, err := readNativeDirectFTOriginalBytes(store, source, 3, hash, 64)
		return err
	}
	unit := read(errors.New("SYNTHETIC: unit not configured"), nil, nil)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(unit))
	require.ErrorContains(t, unit, "DRWA node configuration")
	require.ErrorIs(t, unit, errValueEffectCompletion)
	for name, cause := range map[string]error{"miss": storage.ErrKeyNotFound, "closed": storage.ErrDBIsClosed, "I/O": errors.New("SYNTHETIC: I/O")} {
		err := read(nil, nil, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), name)
		require.ErrorIs(t, err, cause, name)
		require.ErrorContains(t, err, "local DRWA record unavailable", name)
	}
	for name, raw := range map[string][]byte{"empty": {}, "over the bound": make([]byte, 65), "not the named record": []byte("other bytes")} {
		err := read(nil, raw, nil)
		require.Equal(t, errValueEffectCompletion, err, name)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, name)
	}
}

// The pin is not vacuous: each violation kind of a synthetic source is
// reported, and each classified form passes.
func TestQualLaneI3Item3StorePinDetects(t *testing.T) {
	src := `package x
func flattenedTrie(a A) error {
	v, _, err := a.RetrieveValue(k)
	if err != nil || len(v) == 0 {
		return errContent
	}
	return nil
}
func classifiedTrie(a A) error {
	v, _, err := a.RetrieveValue(k)
	if err != nil {
		return keepNodeLocalFault(err, errContent)
	}
	if len(v) == 0 {
		return errContent
	}
	return nil
}
func rawStorer(s S) ([]byte, error) {
	v, err := s.Get(k)
	if err != nil {
		return nil, err
	}
	return v, nil
}
func directStorer(s S) ([]byte, error) {
	return s.GetFromEpoch(k, 1)
}
func swallowedStorer(s S) error {
	_, err := s.Get(k)
	if err != nil {
		return nil
	}
	return nil
}
func classifiedStorer(s S) error {
	_, err := s.Get(k)
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil
	}
	if err != nil {
		return vm.DRWALocalRecordFault("record", err)
	}
	return nil
}
func container(c C) error {
	_, err := c.BuiltInFunctionContainer().Get(name)
	if err != nil {
		return errContent
	}
	return nil
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "synthetic.go", src, 0)
	require.NoError(t, err)
	got := map[string]string{}
	for _, decl := range file.Decls {
		fd := decl.(*ast.FuncDecl)
		for _, v := range laneI3StoreScan(t, fset, fd.Name.Name, fd.Body) {
			got[fd.Name.Name] = v[len(fd.Name.Name)+1:]
		}
	}
	require.Len(t, got, 4, got)
	require.Contains(t, got["flattenedTrie"], "flattened RetrieveValue")
	require.Contains(t, got["rawStorer"], "raw Get")
	require.Contains(t, got["directStorer"], "raw GetFromEpoch(direct)")
	require.Contains(t, got["swallowedStorer"], "swallowed Get")
}
