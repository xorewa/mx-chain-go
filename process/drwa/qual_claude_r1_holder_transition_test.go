package drwa

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// R1 admission A-6, second form ("a statement, pinned by a test, that the
// build cannot open such a store"), SYNTHETIC scope (fresh localnet geneses):
// (1) the genesis write set holds no pending/final head of any class, so a
// fresh genesis has no FINAL holder head; (2) across all non-test code the
// only function that both builds a "final" record key and writes state is
// pendingFinalRecords.save, reached for holder keys only after
// preflightHolderSuccess, which requires the revision-3 record (A-3,
// TestQualClaudeR1HolderBindingTamperedRecordBlocksPromotion). Hence every
// FINAL holder decision head this build can hold has its record; a head
// without one could only come from another build's store, and is then
// refused deterministically by rule (option (i),
// TestQualClaudeR1HolderCurrentReadFailsClosed/record-missing).
func TestQualClaudeR1NoFinalHeadWithoutRecord(t *testing.T) {
	args := qualReaderArgs(false)
	db := qualGenesisAccountsFromArgs(t, args)
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, 17))
	_, err := db.Commit()
	require.NoError(t, err)
	account, err := db.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 16), ErrChan: errChan.NewErrChanWrapper()}
	require.NoError(t, account.(state.UserAccountHandler).GetAllLeaves(channels, context.Background()))
	leaves := 0
	for leaf := range channels.LeavesChan {
		leaves++
		require.False(t, bytes.HasPrefix(leaf.Key(), []byte(pendingFinalPrefix)), "genesis writes no pending/final head")
	}
	require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
	require.Positive(t, leaves)

	writers := map[string]int{}
	fset := token.NewFileSet()
	require.NoError(t, filepath.WalkDir("../..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if base := d.Name(); base == ".git" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			final, writes := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "SaveKeyValue" {
						writes = true
					}
					if sel.Sel.Name == "key" && len(call.Args) > 0 {
						if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Value == `"final"` {
							final = true
						}
					}
				}
				return true
			})
			if final && writes {
				writers[filepath.Base(path)+":"+fn.Name.Name]++
			}
		}
		return nil
	}))
	require.Equal(t, map[string]int{"pendingFinalRecords.go:save": 1}, writers)
}
