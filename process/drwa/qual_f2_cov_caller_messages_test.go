package drwa

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type f2PublicRefusalRow struct {
	Surface   string `json:"surface"`
	Operation string `json:"operation"`
	Text      string `json:"text"`
}

// These are source/format pins, not calls of the protected routes. They
// compare the separately reviewed list to the production literal, sentinel,
// formatter or route inventory. No native admission or error path is invoked.
func TestQualF2CallerVisibleRefusalPinsV3(t *testing.T) {
	base := filepath.Join("..", "..")
	read := func(name string) []f2PublicRefusalRow {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(base, "testscommon", "testdata", "drwa", "lead50", name))
		require.NoError(t, err)
		var rows []f2PublicRefusalRow
		require.NoError(t, json.Unmarshal(raw, &rows))
		return rows
	}
	old := read("public_native_refusal_texts.json")
	historical := read("public_native_refusal_texts_v2.json")
	require.Len(t, historical, 156)
	rows := read("public_native_refusal_texts_v3.json")
	require.Len(t, rows, 155)
	require.Len(t, old, 33)
	pinned := make(map[f2PublicRefusalRow]bool, len(rows))
	for _, row := range rows {
		require.NotEmpty(t, row.Surface)
		require.NotEmpty(t, row.Operation)
		require.NotEmpty(t, row.Text)
		require.False(t, pinned[row], "%+v", row)
		pinned[row] = true
	}
	want := make(map[f2PublicRefusalRow]bool)
	add := func(surface, text string, operations ...string) {
		for _, operation := range operations {
			want[f2PublicRefusalRow{surface, operation, text}] = true
		}
	}
	for _, row := range old {
		add("native-builtin", row.Text, row.Operation)
	}

	file := func(name string) *ast.File {
		t.Helper()
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(base, name), nil, 0)
		require.NoError(t, err)
		return f
	}
	fn := func(name, function string) *ast.FuncDecl {
		t.Helper()
		for _, decl := range file(name).Decls {
			if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == function {
				return f
			}
		}
		t.Fatalf("function %s in %s not found", function, name)
		return nil
	}
	// Pin each literal in its actual output field or message-producing call.
	literal := func(name, function, sink, text string) {
		t.Helper()
		found := false
		match := func(e ast.Expr) bool {
			lit, ok := e.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return false
			}
			value, err := strconv.Unquote(lit.Value)
			require.NoError(t, err)
			return value == text
		}
		ast.Inspect(fn(name, function).Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.KeyValueExpr:
				if key, ok := node.Key.(*ast.Ident); ok && key.Name == sink && match(node.Value) {
					found = true
				}
			case *ast.CallExpr:
				if id, ok := node.Fun.(*ast.Ident); ok && id.Name == sink {
					for _, arg := range node.Args {
						found = found || match(arg)
					}
				}
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == sink {
					for _, arg := range node.Args {
						found = found || match(arg)
					}
				}
			}
			return true
		})
		require.True(t, found, "%s:%s %s %q", name, function, sink, text)
	}
	// Match actual returned sentinel or errors.Join(sentinel, cause),
	// rather than trusting a message which happens to be declared nearby.
	returnsSentinel := func(name, function, symbol string, joined bool) {
		t.Helper()
		found := false
		matches := func(expr ast.Expr) bool {
			switch value := expr.(type) {
			case *ast.Ident:
				return value.Name == symbol
			case *ast.SelectorExpr:
				return value.Sel.Name == symbol
			}
			return false
		}
		ast.Inspect(fn(name, function).Body, func(n ast.Node) bool {
			stmt, ok := n.(*ast.ReturnStmt)
			if !ok {
				return true
			}
			for _, expr := range stmt.Results {
				if !joined && matches(expr) {
					found = true
				}
				if joined {
					call, ok := expr.(*ast.CallExpr)
					if !ok || len(call.Args) != 2 {
						continue
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "NewDRWAPublicError" {
						continue
					}
					public, ok := call.Args[0].(*ast.CallExpr)
					if !ok || len(public.Args) != 0 {
						continue
					}
					display, ok := public.Fun.(*ast.SelectorExpr)
					if !ok || display.Sel.Name != "Error" || !matches(display.X) {
						continue
					}
					original, ok := call.Args[1].(*ast.CallExpr)
					if !ok || len(original.Args) != 2 {
						continue
					}
					join, ok := original.Fun.(*ast.SelectorExpr)
					if ok && join.Sel.Name == "Join" && matches(original.Args[0]) {
						found = true
					}
				}
			}
			return true
		})
		require.True(t, found, "%s:%s return of %s (joined=%t)", name, function, symbol, joined)
	}
	const publicSC = "vm/systemSmartContracts/drwaPublicCall.go"
	const systemVM = "vm/process/systemVM.go"
	const esdt = "vm/systemSmartContracts/esdt.go"
	var public []string
	ast.Inspect(fn(publicSC, "drwaPublicTokenMutation").Body, func(n ast.Node) bool {
		clause, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range clause.List {
			switch value := expr.(type) {
			case *ast.BasicLit:
				operation, err := strconv.Unquote(value.Value)
				require.NoError(t, err)
				public = append(public, operation)
			case *ast.SelectorExpr:
				require.Equal(t, "BuiltInFunctionESDTBurn", value.Sel.Name)
				public = append(public, core.BuiltInFunctionESDTBurn)
			default:
				t.Fatalf("unreviewed public mutation selector %T", value)
			}
		}
		return true
	})
	require.Len(t, public, 23)
	const denied = "DRWA public operation denied"
	literal(publicSC, "executeDRWAESDTCallAtEntry", "ReturnMessage", denied)
	add("system-public", denied, public...)

	drivers := append(RegistrationDriverFunctionNames(), PhaseDriverFunctionNames()...)
	drivers = append(drivers, SetupPhaseOpenFunctionName, SetupPhaseRedriveFunctionName, LifecycleSealRedriveFunctionName)
	require.Len(t, drivers, 13)
	const driverDenied = "DRWA registration driver operation refused"
	literal(publicSC, "driveDRWARegistration", "ReturnMessage", driverDenied)
	add("system-driver", driverDenied, drivers...)

	lease := vm.DRWALeaseOperationFunctions()
	require.Len(t, lease, 9)
	var otherLease []string
	for _, operation := range lease {
		if operation != vm.DRWARegistrationFunction && operation != vm.DRWABootstrapIntentFunction {
			otherLease = append(otherLease, operation)
		}
	}
	const operationDenied = "DRWA operation refused"
	literal(systemVM, "runDRWALeaseOperation", "ReturnMessage", operationDenied)
	add("system-lease", operationDenied, otherLease...)

	const zeroValue = "DRWA bootstrap intent requires zero attached value"
	literal(publicSC, "executeDRWAESDTCallAtEntry", "ReturnMessage", zeroValue)
	add("system-bootstrap", zeroValue, vm.DRWABootstrapIntentFunction)
	const intentDenied = "DRWA bootstrap intent refused"
	literal(systemVM, "runDRWABootstrapIntent", "refused", intentDenied)
	add("system-bootstrap", intentDenied, vm.DRWABootstrapIntentFunction)
	require.Equal(t, "not enough gas", vm.ErrNotEnoughGas.Error())
	returnsSentinel("vm/systemSmartContracts/eei.go", "UseGas", "ErrNotEnoughGas", false)
	add("system-bootstrap", vm.ErrNotEnoughGas.Error(), vm.DRWABootstrapIntentFunction)

	const registrationDenied = "DRWA registration refused"
	literal(systemVM, "runDRWARegistration", "refused", registrationDenied)
	add("system-registration", registrationDenied, vm.DRWARegistrationFunction)
	// This private sentinel is defined in the separate System-SC package.
	registrationSentinel := "invalid DRWA native creation"
	var sentinelFound bool
	ast.Inspect(file("vm/systemSmartContracts/drwaRegistration.go"), func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "errInvalidDRWARegistration" {
			return true
		}
		require.Len(t, spec.Values, 1)
		call, ok := spec.Values[0].(*ast.CallExpr)
		require.True(t, ok)
		require.Len(t, call.Args, 1)
		lit, ok := call.Args[0].(*ast.BasicLit)
		require.True(t, ok)
		got, err := strconv.Unquote(lit.Value)
		require.NoError(t, err)
		require.Equal(t, registrationSentinel, got)
		sentinelFound = true
		return false
	})
	require.True(t, sentinelFound)
	add("system-registration", registrationSentinel, vm.DRWARegistrationFunction)
	for _, message := range []string{"not enough gas", "token name length not in parameters", "callValue not equals with baseIssuingCost"} {
		literal(esdt, "checkBasicCreateArguments", "AddReturnMessage", message)
		add("system-registration", message, vm.DRWARegistrationFunction)
	}
	require.Equal(t, "transaction is not executable and gas will not be consumed", process.ErrTransactionNotExecutable.Error())
	returnsSentinel("process/drwa/registrationCandidate.go", "rejectUnadmittedNativeRegistration", "ErrTransactionNotExecutable", false)
	add("prelease-cross-shard", process.ErrTransactionNotExecutable.Error(), lease...)
	require.Equal(t, "not allowed to write under protected key", process.ErrNotAllowedToWriteUnderProtectedKey.Error())
	returnsSentinel(publicSC, "WithDRWAAccountDeletion", "ErrNotAllowedToWriteUnderProtectedKey", false)
	for _, path := range []string{"process/smartContract/process.go", "process/smartContract/processorV2/processV2.go"} {
		returnsSentinel(path, "deleteAccounts", "ErrNotAllowedToWriteUnderProtectedKey", false)
		returnsSentinel(path, "deleteAccountsNative", "ErrNotAllowedToWriteUnderProtectedKey", false)
	}
	add("account-deletion", process.ErrNotAllowedToWriteUnderProtectedKey.Error(), "VM output account deletion")
	fallback := append(append(append([]string{}, lease...), drivers...), RegistryAcknowledgmentFunctionName)
	for _, message := range []string{"invalid method to call", "ESDT SC disabled"} {
		literal(esdt, "execute", "AddReturnMessage", message)
		add("system-fallback", message, fallback...)
	}

	require.Equal(t, "DRWA carrier function is not executable on the metachain", ErrCarrierNotExecutableOnMetachain.Error())
	returnsSentinel("process/drwa/metachainCarrierNames.go", "ProcessBuiltinFunction", "ErrCarrierNotExecutableOnMetachain", false)
	add("metachain-carrier", ErrCarrierNotExecutableOnMetachain.Error(), MetachainCarrierFunctionNames()...)
	for _, carrier := range []struct {
		operation, text, file, symbol, inner string
		sentinel                             error
		duplicate                            bool
	}{
		{RegistryDeltaFunctionName, "invalid DRWA registry delta", "shardRegistry.go", "ErrInvalidRegistryDelta", "", ErrInvalidRegistryDelta, false},
		{AdminEffectFunctionName, "invalid DRWA admin effect", "adminEffectDestination.go", "ErrInvalidAdminEffect", "", ErrInvalidAdminEffect, false},
		{LifecycleSealFunctionName, "invalid DRWA lifecycle seal", "lifecycleSeal.go", "ErrLifecycleSeal", "Apply", ErrLifecycleSeal, true},
		{BootstrapStateFunctionName, "invalid DRWA bootstrap state", "bootstrapState.go", "ErrBootstrapState", "Apply", ErrBootstrapState, true},
		{SetupPhaseFunctionName, "invalid DRWA setup phase on this shard", "setupShard.go", "ErrSetupShard", "Produce", ErrSetupShard, true},
		{ActivationStateFunctionName, "DRWA activation state refused", "activationState.go", "ErrActivationState", "Apply", ErrActivationState, true},
	} {
		require.Equal(t, carrier.text, carrier.sentinel.Error(), carrier.operation)
		returnsSentinel("process/drwa/"+carrier.file, "ProcessBuiltinFunction", carrier.symbol, false)
		add("shard-carrier", carrier.text, carrier.operation)
		if carrier.operation == AdminEffectFunctionName {
			returnsSentinel("process/drwa/"+carrier.file, "ProcessBuiltinFunction", carrier.symbol, true)
		}
		if carrier.duplicate {
			// Preserve the original typed error chain, but the public
			// boundary must now return exactly one route-only message.
			returnsSentinel("process/drwa/"+carrier.file, "ProcessBuiltinFunction", carrier.symbol, true)
			returnsSentinel("process/drwa/"+carrier.file, carrier.inner, carrier.symbol, false)
			message := errors.Join(carrier.sentinel, carrier.sentinel).Error()
			require.Equal(t, carrier.text+"\n"+carrier.text, message)
			require.Contains(t, historical, f2PublicRefusalRow{"shard-carrier", carrier.operation, message})
			require.NotContains(t, rows, f2PublicRefusalRow{"shard-carrier", carrier.operation, message})
		}
	}
	literal("process/drwa/nativeClassification.go", "AdmitBuiltIn", "NewDRWAPublicError", "DRWA native operation refused")
	add("native-fault", "DRWA native operation refused", "native built-in classification")
	literal(publicSC, "retainDRWAExecutionError", "NewDRWAPublicError", "DRWA system operation refused")
	literal(publicSC, "executeDRWAESDTCallAtEntry", "NewDRWAPublicError", "DRWA system operation refused")
	add("system-fault", "DRWA system operation refused", "System-SC DRWA classification")
	for _, path := range []string{"process/smartContract/process.go", "process/smartContract/processorV2/processV2.go"} {
		literal(path, "deleteAccounts", "NewDRWAPublicError", "DRWA account deletion refused")
	}
	add("account-deletion-fault", "DRWA account deletion refused", "VM output account deletion")
	literal(esdt, "checkBasicCreateArguments", "AddReturnMessage", "DRWA registration refused")
	require.Equal(t, want, pinned)
}
