package drwa

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// R-8 M1 premise (DESIGN_REVIEW_R3 C-2, C-3): the writer census of the
// network-plane head and the INITIAL minimum keys. The only writer is the
// genesis provisioning; every other use is a read. The store freeze
// (state/networkPlaneHeadProtection.go) covers computed keys the census
// cannot see.
func TestQualClaudeR8InitialKeyWriterCensus(t *testing.T) {
	keys := map[string]bool{"genesisPlaneKey": true, "minimumProfileKey": true, "maxEverTokensKey": true,
		"registryProofBytesKey": true, "networkPlaneHeadKey": true}
	uses := map[string]int{}
	writes := map[string]int{}
	files, err := filepath.Glob("*.go")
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
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			key := name + ":" + fd.Name.Name
			ast.Inspect(fd, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && keys[id.Name] {
					uses[key]++
				}
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SaveKeyValue" {
						found := false
						ast.Inspect(fd, func(m ast.Node) bool {
							if id, ok := m.(*ast.Ident); ok && keys[id.Name] {
								found = true
							}
							return true
						})
						if found {
							writes[key]++
						}
					}
				}
				return true
			})
		}
	}
	require.Equal(t, map[string]int{"minimumGenesis.go:provisionMinimumGenesis": 1}, writes,
		"the only function that writes the INITIAL keys is the genesis provisioning")
	require.Equal(t, map[string]int{
		// The genesis writer and the shared decoder.
		"minimumGenesis.go:provisionMinimumGenesis": 4,
		"minimumGenesis.go:readMinimumGenesisItems": 4,
		// Reads (RetrieveValue / trie Get) of the plane head or plane state.
		"nativeInitialPlane.go:requireNativeInitialNonmembership":     1,
		"nativePlanePriorState.go:observePriorNativePlaneHead":        1,
		"metaControlPriorState.go:observePriorMetaControlPlane":       1,
		"activationHost.go:activationPlane":                           1,
		"setupTransitionHost.go:setupPlane":                           1,
		"registrationAdmissionDecisionIngress.go:ReadScopedAuthority": 1,
		"registrationEnrolmentIngress.go:ReadScopedAuthority":         1,
		"registrationWithdrawalIngress.go:ReadScopedAuthority":        1,
		"registrationAckNativeProducer.go:nativeRegistrationLegs":     1,
		// A prospective DATA encoder with no writer in this candidate
		// ("no owner writes it in this row"); the store freeze refuses any
		// write through it.
		"networkPlaneCodec.go:runtimeHead": 1,
	}, uses, "every reference to the INITIAL keys; any new one must be classified as a read or a genesis write")
}

// The key literals are defined once, so no other package forms them by text.
func TestQualClaudeR8InitialKeyLiteralsDefinedOnce(t *testing.T) {
	literals := []string{`"DRWA@plane@current"`, `"DRWA@plane@state"`, `"DRWA@profile@minimum"`,
		`"DRWA@param@maxEverRegulatedTokens"`, `"DRWA@param@registryProofBytes"`}
	found := map[string][]string{}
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
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, literal := range literals {
			if strings.Contains(string(src), literal) {
				found[literal] = append(found[literal], filepath.ToSlash(path))
			}
		}
		return nil
	}))
	for _, literal := range literals {
		require.Equal(t, []string{"../../common/constants.go"}, found[literal], literal)
	}
}

// Deterministic-halt check (coordinator, item 1 follow-up): under the freeze
// a write of a frozen key fails the metachain block on every node, so a
// user-reachable path to one would halt the chain. The only writer is
// provisionMinimumGenesis; it is reached only through the genesis stage of
// PrepareInitialProgrammeGenesis (and InitializeProgrammeGenesis, which only
// tests call). Across all non-test code the only caller of either entry is
// the metachain genesis block creator; provisionMinimumGenesis itself is
// called only by that stage.
func TestQualClaudeR8MinimumWriterReachableOnlyFromGenesis(t *testing.T) {
	calls := map[string]map[string]int{}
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
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var name string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			}
			switch name {
			case "provisionMinimumGenesis", "PrepareInitialProgrammeGenesis", "InitializeProgrammeGenesis":
				if calls[name] == nil {
					calls[name] = map[string]int{}
				}
				calls[name][filepath.ToSlash(path)]++
			}
			return true
		})
		return nil
	}))
	require.Equal(t, map[string]map[string]int{
		"provisionMinimumGenesis":        {"../../process/drwa/initialProgrammeGenesis.go": 1},
		"PrepareInitialProgrammeGenesis": {"../../genesis/process/metaGenesisBlockCreator.go": 1, "../../process/drwa/initialProgrammeGenesis.go": 1},
	}, calls)
}

// Even if reached after genesis, the writer refuses before any write: it
// requires an empty accounts root (provisionGenesis), and so does the
// genesis stage. A post-genesis call cannot write a minimum key.
func TestQualClaudeR8MinimumWriterRefusesAfterGenesis(t *testing.T) {
	cfg, _ := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	account, err := db.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	require.NoError(t, db.SaveAccount(account))
	_, err = db.Commit()
	require.NoError(t, err)
	root, err := db.RootHash()
	require.NoError(t, err)
	err = (&protectedState{accounts: db}).provisionMinimumGenesis(qualDRWADevelopmentMinimumGenesis(t))
	require.ErrorIs(t, err, errInvalidGenesisState)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, db.JournalLen())
}
