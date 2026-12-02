package core

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-25, Plan L435, F.5 D17: every production call site that can execute a
// built-in function or write native token state outside one. The classified
// dispatch is BlockChainHookImpl.ProcessBuiltInFunction (admission before the
// first effect) and the metadata save guard. This lexical inventory fails
// when a new call site appears, so a new path cannot bypass classification
// unnoticed. It is a source inventory, not a runtime dominance proof.
func TestQualSP225TokenEffectCallSitesAreClosed(t *testing.T) {
	watched := map[string]bool{
		"ProcessBuiltinFunction":                     true, // a built-in function object, directly
		"ProcessBuiltinFunctionWithESDTTransferGate": true,
		"ProcessBuiltinFunctionWithDRWASupplyGate":   true,
		"ProcessBuiltInFunction":                     true, // the hook dispatch
		"SaveNFTMetaData":                            true, // native storage write outside a built-in
		"SaveNFTMetaDataToSystemAccount":             true,
	}
	expected := map[string][]string{
		// The classified dispatch and its guard.
		"process/smartContract/hooks/blockChainHook.go": {"ProcessBuiltinFunction", "SaveNFTMetaData"},
		// Callers of the classified dispatch: both SC processors (transactions,
		// SCRs, async calls, callbacks, refunds, relayed) and the System-SC context.
		"process/smartContract/process.go":               {"ProcessBuiltInFunction", "SaveNFTMetaDataToSystemAccount"},
		"process/smartContract/processorV2/processV2.go": {"ProcessBuiltInFunction", "SaveNFTMetaDataToSystemAccount"},
		"vm/systemSmartContracts/eei.go":                 {"ProcessBuiltInFunction"},
		// DRWA-owned operations. The identifier probe stops before any effect;
		// the others are regulated routes and are not installed in a dispatcher.
		"process/drwa/nativeClassification.go":  {"ProcessBuiltinFunctionWithESDTTransferGate"},
		"process/drwa/routeAdmission.go":        {"ProcessBuiltinFunctionWithESDTTransferGate"},
		"process/drwa/supplyNativeOperation.go": {"ProcessBuiltinFunctionWithDRWASupplyGate"},
		"process/drwa/burnForAllAbsence.go":     {"ProcessBuiltinFunction"},
		// SP2-32: the protected admin leg. The native role, setting and type
		// built-ins of a regulated token run only from the verified context of
		// a metachain ESDT system contract result (Part A L3242-3246); the
		// function is in the processing container and classified by the gate
		// as carrying no public identifier (builtInIdentifiers).
		"process/drwa/adminEffectDestination.go": {"ProcessBuiltinFunction"},
		// SP2-40 private metadata component: the original rollback operation
		// owns the current lifecycle/evaluated header. The exact native
		// metadata selector, local token/nonce/locus and complete field mask
		// must pass independent host verification before the native write
		// guard is opened. No public dispatcher installs this component;
		// TestF2SP240RawMetadataDenial preserves public classification.
		"process/drwa/metadataNativeMutation.go": {"ProcessBuiltinFunction"},
	}
	root := filepath.Join("..", "..")
	actual := make(map[string][]string)
	require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			// DEFECTS 51: an entry that vanishes during the walk - another package's
			// test creates and deletes its own directories while packages run in
			// parallel - is skipped; only a not-exist error, only for a path other
			// than the root, only for an entry that is not a Go file. Every other
			// walk error stays fatal.
			if path != root && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return err
		}
		relative := filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
		if entry.IsDir() {
			switch relative {
			case ".git", "testscommon", "integrationTests", "scripts", "docker", "cmd/assessment":
				return filepath.SkipDir
			}
			if strings.HasSuffix(relative, "/mock") || strings.HasSuffix(relative, "/disabled") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(relative, ".go") || strings.HasSuffix(relative, "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !strings.Contains(string(raw), "BuiltinFunction") && !strings.Contains(string(raw), "BuiltInFunction") && !strings.Contains(string(raw), "SaveNFTMetaData") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), relative, raw, 0)
		if parseErr != nil {
			return parseErr
		}
		seen := make(map[string]bool)
		ast.Inspect(file, func(node ast.Node) bool {
			call, isCall := node.(*ast.CallExpr)
			if !isCall {
				return true
			}
			if selector, isSelector := call.Fun.(*ast.SelectorExpr); isSelector && watched[selector.Sel.Name] {
				seen[selector.Sel.Name] = true
			}
			return true
		})
		for name := range seen {
			actual[relative] = append(actual[relative], name)
		}
		sort.Strings(actual[relative])
		return nil
	}))
	require.Equal(t, expected, actual)
}

// In the classified dispatch the admission is the first call after the
// function lookup and precedes account resolution and the native function.
func TestQualSP225HookAdmissionPrecedesNativeEffects(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "process", "smartContract", "hooks", "blockChainHook.go"))
	require.NoError(t, err)
	fileSet := token.NewFileSet()
	file, err := parser.ParseFile(fileSet, "blockChainHook.go", raw, 0)
	require.NoError(t, err)
	order := map[string]int{}
	position := 0
	for _, declaration := range file.Decls {
		function, isFunction := declaration.(*ast.FuncDecl)
		if !isFunction || function.Name.Name != "ProcessBuiltInFunction" {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if call, isCall := node.(*ast.CallExpr); isCall {
				if selector, isSelector := call.Fun.(*ast.SelectorExpr); isSelector {
					position++
					if _, recorded := order[selector.Sel.Name]; !recorded {
						order[selector.Sel.Name] = position
					}
				}
			}
			return true
		})
	}
	for _, name := range []string{"Get", "admitDRWABuiltIn", "getUserAccounts", "processMaxBuiltInCounters", "JournalLen", "ProcessBuiltinFunction", "SaveAccount"} {
		require.Contains(t, order, name)
	}
	require.Less(t, order["Get"], order["admitDRWABuiltIn"])
	for _, later := range []string{"getUserAccounts", "processMaxBuiltInCounters", "JournalLen", "ProcessBuiltinFunction", "SaveAccount", "RevertToSnapshot"} {
		require.Less(t, order["admitDRWABuiltIn"], order[later], later)
	}
}

// The reviewed SP2-40 direct-native call is a private, uninstalled
// component, not an exception for public metadata built-ins. Keep its
// owner and admission order explicit in addition to the full inventory.
func TestQualF2SP240PrivateMetadataGuardedCallSite(t *testing.T) {
	root := filepath.Join("..", "..", "process", "drwa")
	files, err := os.ReadDir(root)
	require.NoError(t, err)
	calls := map[string][]string{}
	order := map[string]int{}
	for _, entry := range files {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, entry.Name()), nil, 0)
		require.NoError(t, err)
		for _, declaration := range file.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			pos := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name string
				switch f := call.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				if name == "executeMetadataMutation" || name == "runMetadataMutation" {
					calls[name] = append(calls[name], entry.Name()+":"+fn.Name.Name)
				}
				if entry.Name() != "metadataNativeMutation.go" {
					return true
				}
				pos++
				key := fn.Name.Name + ":" + name
				if _, exists := order[key]; !exists {
					order[key] = pos
				}
				return true
			})
		}
	}
	require.Empty(t, calls["executeMetadataMutation"], "no installed product caller")
	require.Equal(t, []string{"metadataNativeMutation.go:executeMetadataMutation"}, calls["runMetadataMutation"])
	for _, key := range []string{"executeMetadataMutation:withWrite", "executeMetadataMutation:withCurrent", "executeMetadataMutation:runMetadataMutation",
		"runMetadataMutation:metadataExpected", "runMetadataMutation:verifyRegistrationState", "runMetadataMutation:VerifyMetadataMutation",
		"runMetadataMutation:admit", "runMetadataMutation:ProcessBuiltinFunction", "runMetadataMutation:SaveAccount"} {
		require.Contains(t, order, key)
	}
	require.Less(t, order["executeMetadataMutation:withWrite"], order["executeMetadataMutation:withCurrent"])
	require.Less(t, order["executeMetadataMutation:withCurrent"], order["executeMetadataMutation:runMetadataMutation"])
	require.Less(t, order["runMetadataMutation:metadataExpected"], order["runMetadataMutation:VerifyMetadataMutation"])
	require.Less(t, order["runMetadataMutation:verifyRegistrationState"], order["runMetadataMutation:VerifyMetadataMutation"])
	require.Less(t, order["runMetadataMutation:VerifyMetadataMutation"], order["runMetadataMutation:admit"])
	require.Less(t, order["runMetadataMutation:admit"], order["runMetadataMutation:ProcessBuiltinFunction"])
	require.Less(t, order["runMetadataMutation:ProcessBuiltinFunction"], order["runMetadataMutation:SaveAccount"])
}
