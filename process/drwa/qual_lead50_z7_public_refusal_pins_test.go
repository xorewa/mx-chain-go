package drwa

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Owner 133.5: pin the deterministic, public shard-native operation text.
// This is a source and display-contract check; no admission is invoked.
func TestQualLead50Z7PublicNativeRefusalPin(t *testing.T) {
	const prefix = "DRWA regulated token: public native operation denied"
	require.Equal(t, prefix, ErrRegulatedTokenOperation.Error())

	var rows []struct {
		Operation string `json:"operation"`
		Text      string `json:"text"`
	}
	base := filepath.Join("..", "..", "testscommon", "testdata", "drwa")
	raw, err := os.ReadFile(filepath.Join(base, "lead50", "public_native_refusal_texts.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rows))
	require.Len(t, rows, 33)
	pinned := make(map[string]bool, len(rows))
	for _, row := range rows {
		require.NotEmpty(t, row.Operation)
		require.False(t, pinned[row.Operation], row.Operation)
		pinned[row.Operation] = true
		require.Equal(t, prefix+": "+row.Operation, row.Text)
	}

	public := map[string]bool{core.BuiltInFunctionESDTTransfer: true, core.BuiltInFunctionESDTNFTTransfer: true, core.BuiltInFunctionMultiESDTNFTTransfer: true}
	for operation := range builtInTokenFunctions {
		public[operation] = true
	}
	require.Equal(t, public, pinned)

	var inventory struct {
		Rows []struct {
			Layer     string `json:"layer"`
			Operation string `json:"operation_name"`
			Class     string `json:"normalized_class"`
		} `json:"rows"`
	}
	raw, err = os.ReadFile(filepath.Join(base, "t10", "inventory_01.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &inventory))
	inventoryPublic := make(map[string]bool)
	for _, row := range inventory.Rows {
		if row.Layer == "builtin_factory" && row.Class != "OUT_OF_SCOPE" {
			inventoryPublic[row.Operation] = true
		}
	}
	require.Equal(t, inventoryPublic, pinned)

	// Tie the literal list to the actual production formatter without
	// constructing an admission or exercising any exceptional route.
	file, err := parser.ParseFile(token.NewFileSet(), "nativeClassification.go", nil, 0)
	require.NoError(t, err)
	formatters := 0
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "AdmitBuiltIn" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sentinel, ok := call.Args[1].(*ast.Ident)
			if !ok || sentinel.Name != "ErrRegulatedTokenOperation" {
				return true
			}
			formatters++
			require.Len(t, call.Args, 3)
			formatter, ok := call.Fun.(*ast.SelectorExpr)
			require.True(t, ok)
			require.Equal(t, "Errorf", formatter.Sel.Name)
			pkg, ok := formatter.X.(*ast.Ident)
			require.True(t, ok)
			require.Equal(t, "fmt", pkg.Name)
			literal, ok := call.Args[0].(*ast.BasicLit)
			require.True(t, ok)
			format, err := strconv.Unquote(literal.Value)
			require.NoError(t, err)
			require.Equal(t, "%w: %s", format)
			operation, ok := call.Args[2].(*ast.SelectorExpr)
			require.True(t, ok)
			require.Equal(t, "Function", operation.Sel.Name)
			input, ok := operation.X.(*ast.Ident)
			require.True(t, ok)
			require.Equal(t, "input", input.Name)
			return true
		})
	}
	require.Equal(t, 1, formatters, "explicit text changes require public review")
}
