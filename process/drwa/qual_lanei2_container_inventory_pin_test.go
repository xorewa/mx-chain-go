package drwa

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane I2 P0, entry 316 sweep. Every name DRWA production code adds to a
// built-in container must be known to the built-in admission's inventory
// (builtInIdentifiers): on a shard the admission runs before the function,
// and a container name the inventory does not list is the fatal class, which
// fails every node's block on user bytes (the chain halts). The upstream 42
// are pinned by TestQualSP225BuiltInTablesMatchInventoryAndContainer.
//
// This pin finds every `<container>.Add(name, function)` call in the non-test
// files of process/drwa and factory/processing (the only packages that build
// DRWA containers) and fails on a site it does not list. Each listed site
// names the function names it can add and how they are covered.
func TestQualLaneI2EveryInstalledNameIsInTheAdmissionInventory(t *testing.T) {
	type coverage int
	const (
		// The inventory answers for the name: no fatal class.
		inventory coverage = iota
		// Metachain container only: the consensus metachain hook has no
		// admission (createVMFactoryMeta passes a nil classifier,
		// factory/processing/blockProcessorCreator.go createVMFactoryMeta).
		metachainOnly
		// Shard container, installed only by a route this candidate does not
		// wire (no non-test caller sets it). Before that route is enabled its
		// name must be added to the inventory; this row then moves to
		// inventory.
		notWired
	)
	type site struct {
		names []string
		cover coverage
	}
	sites := map[string]site{
		"process/drwa/emergencyRouteInstall.go:InstallEmergencyCarrierName:emergencyHeadCarrierFunction": {[]string{emergencyHeadCarrierFunction}, metachainOnly},
		"process/drwa/emergencyRouteInstall.go:InstallEmergencyDestination:emergencyHeadCarrierFunction": {[]string{emergencyHeadCarrierFunction}, notWired},
		"process/drwa/metachainCarrierNames.go:InstallMetachainCarrierNames:name":                        {MetachainCarrierFunctionNames(), metachainOnly},
		"process/drwa/metachainCarrierNames.go:InstallEmergencyMetachainCarrierName:EmergencyHeadCarrierFunction": {
			[]string{EmergencyHeadCarrierFunction}, metachainOnly},
		"process/drwa/nativeInitialSupplyIngress.go:InstallNativeInitialSupplyOriginal:NativeInitialSupplyFunctionName": {
			[]string{NativeInitialSupplyFunctionName}, inventory},
		"process/drwa/holderNativeDecisionIngress.go:InstallNativeHolderDecisionOriginals:name": {
			[]string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction}, inventory},
		"process/drwa/rootNativePhaseCarrier.go:InstallRootNativeReplicaCarrier:RootNativeReplicaFunctionName": {
			[]string{RootNativeReplicaFunctionName}, notWired},
		"factory/processing/drwaLifecycleSeal.go:installDRWALifecycleSeal:drwa.LifecycleSealFunctionName": {
			[]string{LifecycleSealFunctionName}, inventory},
		"factory/processing/drwaLifecycleSeal.go:installDRWABootstrapState:drwa.BootstrapStateFunctionName": {
			[]string{BootstrapStateFunctionName}, inventory},
		"factory/processing/drwaLifecycleSeal.go:installDRWABootstrapState:drwa.ActivationStateFunctionName": {
			[]string{ActivationStateFunctionName}, inventory},
		"factory/processing/drwaSetup.go:installDRWASetupShard:drwa.SetupPhaseFunctionName": {[]string{SetupPhaseFunctionName}, inventory},
		"factory/processing/drwaAdminEffects.go:installDRWAAdminEffects:drwa.AdminEffectFunctionName": {
			[]string{AdminEffectFunctionName}, inventory},
		"factory/processing/drwaShardRegistry.go:installDRWAShardRegistry:drwa.RegistryDeltaFunctionName": {
			[]string{RegistryDeltaFunctionName}, inventory},
		"factory/processing/drwaEmergencySources.go:installDRWAEmergencyShardCarrier:drwa.EmergencyHeadCarrierFunction": {
			[]string{EmergencyHeadCarrierFunction}, notWired},
	}

	found := laneI2ContainerAddSites(t, filepath.Join("..", ".."), "process/drwa", "factory/processing")
	var keys []string
	for key := range sites {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	require.Equal(t, keys, found, "every DRWA container Add site is listed, and every listed site exists")

	for _, key := range keys {
		s := sites[key]
		for _, name := range s.names {
			_, err := builtInIdentifiers(nil, &vmcommon.ContractCallInput{Function: name,
				VMInput: vmcommon.VMInput{Arguments: [][]byte{[]byte(qualSP225Regulated)}}})
			switch s.cover {
			case inventory:
				if name == NativeInitialSupplyFunctionName {
					// Decided by AdmitBuiltIn before the inventory: the
					// reserved entry's own public refusal.
					admission, _ := qualSP225Admission(t)
					err = admission.AdmitBuiltIn(&initialSupplyOriginalFunction{setup: &SetupShard{}},
						&vmcommon.ContractCallInput{Function: name})
					require.Error(t, err)
					require.False(t, errors.Is(err, vm.ErrDRWAExecution), "%s: %s", key, name)
					continue
				}
				require.NoError(t, err, "%s: %s", key, name)
			case metachainOnly:
				// The metachain consensus hook runs no admission; its
				// carrier names never meet the inventory on consensus.
			case notWired:
				// Not covered: the pin fails if the inventory starts
				// answering for it without the row moving to inventory.
				require.ErrorIs(t, err, errUnknownBuiltIn, "%s: %s", key, name)
			}
		}
	}
}

// laneI2ContainerAddSites lists file:function:nameExpr for every two-argument
// Add call on a receiver named like a built-in container (builtIns,
// container) in the non-test Go files of the given directories.
func laneI2ContainerAddSites(t *testing.T, root string, dirs ...string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		require.NoError(t, err)
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, filepath.Join(root, dir, name), nil, 0)
			require.NoError(t, err)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) != 2 {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Add" {
						return true
					}
					receiver, ok := sel.X.(*ast.Ident)
					if !ok || (receiver.Name != "builtIns" && receiver.Name != "container") {
						return true
					}
					var b strings.Builder
					require.NoError(t, printer.Fprint(&b, fset, call.Args[0]))
					if b.String() == "block.ReceiptBlock" {
						// The interceptor/preprocessor container of receipts,
						// not a built-in container.
						return true
					}
					out = append(out, dir+"/"+name+":"+fn.Name.Name+":"+b.String())
					return true
				})
			}
		}
	}
	sort.Strings(out)
	return out
}
