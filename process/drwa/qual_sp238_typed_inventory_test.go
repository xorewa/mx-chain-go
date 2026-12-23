package drwa

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// F6 (entry 316): the SP2-38 metachain pre-OPEN inventory found funding
// acceptance sites by the spelling `funding.Accept(` / `funding.accept(`, so
// the emergency head acceptance `r.funding.AcceptEmergencyReserve(` was not
// in it, and found operations by the names of three default lists, so the
// operations registered by the other installers were not in it. This file
// finds both by type: every call of a CarrierFunding method that accepts a
// carrier's funding, and every call of a function that writes a metachain
// dispatch table (driver, carrier outcome or lease operation). It is a
// source inventory, not a reachability proof.

// sp238FundingMethodAccepts classifies every method of *CarrierFunding:
// true when the call accepts (writes) a carrier's funding reservation.
// Plans, preflights, quotes and reads are false. A method added to the
// owner fails TestQualSP238TypedPreOpenInventory until it is classified.
var sp238FundingMethodAccepts = map[string]bool{
	"Accept": true, "accept": true, "AcceptEmergencyReserve": true,
	"AcknowledgeRegistryDelta": false, "CurrentPrice": false, "IsInterfaceNil": false, "Outcome": false,
	"Quote": false, "Read": false, "ReadEmergencyReserve": false, "Redrive": false, "RedriveRegistryDelta": false,
	"acceptPlan": false, "acceptWrite": false, "admitsAccept": false, "admitsAcceptWrite": false,
	"admitsAcceptWriteWithReads": false, "binding": false, "budget": false, "decode": false,
	"decodeEmergencyReserve": false, "emergencyReserveKey": false, "emergencyReservePlan": false,
	"encode": false, "encodeEmergencyReserve": false, "load": false, "priceIdentity": false,
	"quoteActiveCarrier": false, "save": false, "saveEncoded": false, "settleEmergencyReserve": false,
}

// sp238AccumulatorMethodWrites classifies every method of *OpenEffects:
// true when the call changes the open-effect accumulator.
var sp238AccumulatorMethodWrites = map[string]bool{
	"Initialize": true, "Add": true, "Remove": true, "save": true,
	"IsInterfaceNil": false, "key": false, "load": false, "member": false, "Read": false, "OpenEffects": false,
}

// sp238FunctionLabel names the function around a line exactly as
// sp238ProductSites does, so both inventories compare.
func sp238FunctionLabel(raw []byte, line int) string {
	function := ""
	for index, text := range strings.Split(string(raw), "\n") {
		if index+1 > line {
			break
		}
		if strings.HasPrefix(text, "func ") {
			function = strings.SplitN(strings.TrimPrefix(text, "func "), "(", 3)[0] + "(" + strings.SplitN(strings.SplitN(text, "(", 3)[1], ")", 2)[0] + ")"
			if strings.HasPrefix(text, "func (") {
				function = strings.TrimSpace(strings.SplitN(strings.SplitN(text, ")", 2)[1], "(", 2)[0])
			}
		}
	}
	return function
}

type sp238TypedInventory struct {
	fundingMethods []string
	// accumulatorMethods, accumulator and adminOpens are sections 2 and 3 by
	// type: every change of the accumulator outside its owner file, and
	// every call of AdminEffects.Open.
	accumulatorMethods []string
	accumulator        map[string]bool
	adminOpens         map[string]bool
	accepts            map[string]bool
	ownerAccepts       map[string]bool
	writers            map[string]bool
	registrations      map[string]bool
}

func sp238TypedPreOpenInventory(t *testing.T, overlay map[string][]byte) sp238TypedInventory {
	t.Helper()
	dirs := sp279ProductionDirs(t, overlay)
	raw := map[string][]byte{}
	for _, sources := range dirs {
		for _, source := range sources {
			raw[source.path] = source.raw
		}
	}
	inventory := sp238TypedInventory{accepts: map[string]bool{}, ownerAccepts: map[string]bool{},
		writers: map[string]bool{}, registrations: map[string]bool{}, accumulator: map[string]bool{}, adminOpens: map[string]bool{}}
	methods := map[string]bool{}
	accumulatorMethods := map[string]bool{}
	for _, context := range sp279BuildContexts() {
		fset := token.NewFileSet()
		parsed := map[string][]*ast.File{}
		for dir, sources := range dirs {
			for _, source := range sources {
				match, err := true, error(nil)
				if overlay[source.path] == nil {
					match, err = context.MatchFile(filepath.Dir(source.path), filepath.Base(source.path))
				}
				require.NoError(t, err, source.path)
				if !match {
					continue
				}
				file, err := parser.ParseFile(fset, source.path, source.raw, parser.SkipObjectResolution)
				require.NoError(t, err, source.path)
				parsed[dir] = append(parsed[dir], file)
			}
		}
		importer := &sp279Importer{external: map[string]*types.Package{}}
		check := func(dir, path string) (*types.Package, *types.Info) {
			info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{},
				Defs: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
			config := types.Config{Importer: importer, Error: func(error) {}, FakeImportC: true}
			pkg, _ := config.Check(path, fset, parsed[dir], info)
			return pkg, info
		}
		drwa, drwaInfo := check(".", sp279DRWAPath)
		importer.drwa = drwa
		infos := map[string]*types.Info{".": drwaInfo}
		for dir, files := range parsed {
			for _, file := range files {
				for _, spec := range file.Imports {
					if dir != "." && strings.Trim(spec.Path.Value, "`\"") == sp279DRWAPath && infos[dir] == nil {
						_, infos[dir] = check(dir, "census/"+dir)
					}
				}
			}
		}
		owner, ok := drwa.Scope().Lookup("CarrierFunding").(*types.TypeName)
		require.True(t, ok)
		set := types.NewMethodSet(types.NewPointer(owner.Type()))
		for index := 0; index < set.Len(); index++ {
			methods[set.At(index).Obj().Name()] = true
		}
		accumulator, ok := drwa.Scope().Lookup("OpenEffects").(*types.TypeName)
		require.True(t, ok)
		accumulatorSet := types.NewMethodSet(types.NewPointer(accumulator.Type()))
		for index := 0; index < accumulatorSet.Len(); index++ {
			accumulatorMethods[accumulatorSet.At(index).Obj().Name()] = true
		}
		admin, ok := drwa.Scope().Lookup("AdminEffects").(*types.TypeName)
		require.True(t, ok)
		dispatch := map[types.Type]bool{}
		for _, name := range []string{"DriverOperation", "CarrierOutcomeReader", "LeaseOperation"} {
			object, found := drwa.Scope().Lookup(name).(*types.TypeName)
			require.True(t, found, name)
			dispatch[object.Type()] = true
		}
		label := func(position token.Pos) string {
			at := fset.Position(position)
			file := filepath.Clean(at.Filename)
			return file + " " + sp238FunctionLabel(raw[file], at.Line)
		}
		// Section 1: every call of an accepting method of the owner.
		for selector, selection := range drwaInfo.Selections {
			receiver := selection.Recv()
			if pointer, isPointer := receiver.(*types.Pointer); isPointer {
				receiver = pointer.Elem()
			}
			named, isNamed := receiver.(*types.Named)
			if selection.Kind() != types.MethodVal || !isNamed {
				continue
			}
			site := label(selector.Sel.Pos())
			if named.Obj() == accumulator && sp238AccumulatorMethodWrites[selector.Sel.Name] &&
				!strings.HasPrefix(site, "openEffectAccumulator.go ") {
				inventory.accumulator[site+" "+selector.Sel.Name] = true
			}
			if named.Obj() == admin && selector.Sel.Name == "Open" {
				inventory.adminOpens[site] = true
			}
			if named.Obj() != owner || !sp238FundingMethodAccepts[selector.Sel.Name] {
				continue
			}
			if strings.HasPrefix(site, "carrierFunding.go ") || strings.HasPrefix(site, "carrierEmergencyReserve.go ") {
				inventory.ownerAccepts[site] = true
			} else {
				inventory.accepts[site] = true
			}
		}
		// Section 4: the functions that write a dispatch table, then every
		// call of one of them in the checked packages.
		writers := map[types.Object]bool{}
		for _, file := range parsed["."] {
			for _, declaration := range file.Decls {
				function, isFunction := declaration.(*ast.FuncDecl)
				if !isFunction || function.Body == nil {
					continue
				}
				ast.Inspect(function.Body, func(node ast.Node) bool {
					assign, isAssign := node.(*ast.AssignStmt)
					if !isAssign {
						return true
					}
					for _, left := range assign.Lhs {
						index, isIndex := left.(*ast.IndexExpr)
						if !isIndex {
							continue
						}
						if table, typed := drwaInfo.Types[index.X]; typed {
							if mapType, isMap := table.Type.Underlying().(*types.Map); isMap && dispatch[mapType.Elem()] {
								writers[drwaInfo.Defs[function.Name]] = true
								inventory.writers[label(function.Pos())] = true
							}
						}
					}
					return true
				})
			}
		}
		for dir, info := range infos {
			for _, file := range parsed[dir] {
				ast.Inspect(file, func(node ast.Node) bool {
					call, isCall := node.(*ast.CallExpr)
					if !isCall {
						return true
					}
					var callee *ast.Ident
					switch function := call.Fun.(type) {
					case *ast.Ident:
						callee = function
					case *ast.SelectorExpr:
						callee = function.Sel
					}
					if callee == nil || !writers[info.Uses[callee]] {
						return true
					}
					argument := ""
					if len(call.Args) > 0 {
						argument = types.ExprString(call.Args[0])
					}
					inventory.registrations[fmt.Sprintf("%s: %s(%s)", label(call.Pos()), callee.Name, argument)] = true
					return true
				})
			}
		}
	}
	for name := range methods {
		inventory.fundingMethods = append(inventory.fundingMethods, name)
	}
	sort.Strings(inventory.fundingMethods)
	inventory.accumulatorMethods = sp238Keys(accumulatorMethods)
	return inventory
}

func sp238Keys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// sp238TypedAccepts is section 1 by type: every call outside the owner of a
// method that accepts a carrier's funding.
var sp238TypedAccepts = []string{
	"activationStateOrigin.go fundInitial",
	"adminEffectOrigin.go Open",
	"bootstrapStateOrigin.go Replicate",
	"directHolderNativeOwner.go reserve",
	"emergencyReplication.go dispatchVersion",
	// F6: the token-prepaid emergency head acceptance (AcceptEmergencyReserve).
	// It is reached only through the EmergencyStageFunctionName driver of
	// the selected emergency route (sp238ConditionalRegistrations), which no
	// production constructor installs. Whether this site is pre-OPEN work the
	// accumulator must count is the SP2-38/SP2-54 owner's decision; this
	// inventory records the site.
	"emergencyReplication.go stageTokenPrepaid",
	"lifecycleSealOrigin.go Replicate",
	"registryRegistration.go prepareRegistration",
	"setupOrigin.go OpenPhase",
}

// sp238DefaultRegistrations are the dispatch registrations of the default
// installers; each registered name is one of the operations or carrier
// readers that TestQualSP238MetachainPreOpenInventory classifies (sections
// 4 and 5). The value names the classified list the argument comes from.
var sp238DefaultRegistrations = map[string]string{
	"../../factory/processing/drwaActivationIngress.go installDRWAActivationIngress: SetLeaseOperation(vm.DRWAActivationFunction)":                                                                                            "vm.DRWAActivationFunction (section 4)",
	"../../factory/processing/drwaPhaseDrivers.go installDRWAPhaseDrivers: SetPhaseDriverOperations(drivers)":                                                                                                                 "PhaseDriverFunctionNames and the bootstrap/activation carrier readers (sections 4, 5)",
	"../../factory/processing/drwaRegistrationEffects.go installDRWARegistrationOwners(classification *drwa.MetaClassification, finality process.DRWAFinalityImportHandler): SetCarrierOutcome(drwa.AdminEffectFunctionName)": "AdminEffectFunctionName (section 5)",
	"../../factory/processing/drwaRegistrationIngress.go installDRWARegistrationIngress: SetLeaseOperation(operation.name)":                                                                                                   "the lease-bound functions vm.DRWALeaseOperationFunctions (section 4)",
	"../../factory/processing/drwaSetup.go installDRWASetupOperations: SetCarrierOutcome(carrier)":                                                                                                                            "SetupPhaseFunctionName and LifecycleSealFunctionName (section 5)",
	"../../factory/processing/drwaSetup.go installDRWASetupOperations: SetDriverOperation(function)":                                                                                                                          "SetupPhaseOpen/SetupPhaseRedrive/LifecycleSealRedrive function names (section 4)",
	"../../factory/processing/drwaSetup.go installDRWASetupOperations: SetLeaseOperation(vm.DRWASetupOpenFunction)":                                                                                                           "vm.DRWASetupOpenFunction (section 4)",
	"../../factory/processing/drwaSetup.go installDRWASetupOperations: SetLeaseOperation(vm.DRWASetupSealFunction)":                                                                                                           "vm.DRWASetupSealFunction (section 4)",
}

// sp238ConditionalRegistrations register operations outside the default
// lists of sections 4 and 5. Each is installed only through a path no
// production code takes on this candidate (git grep of non-test sources):
//   - the selected emergency route: installDRWAEmergencyMetaRoute needs
//     ProcessComponentsFactoryArgs.DRWAEmergencyRouteSelection, set only by
//     node.NewNodeRunnerWithDRWAC7AndEmergency, which has no production
//     caller (cmd/node uses NewNodeRunnerWithDRWAC7Sources);
//   - the emergency native sources: ProcessComponentsFactoryArgs.DRWAEmergencySources
//     is assigned by no production code;
//   - the root gas phase: AttachDRWARootGasPhase and AttachDRWARootPhaseAck
//     have no production caller; InstallRootPaidAckCarrier has none.
//
// Their funding and accumulator treatment for pre-OPEN work is not settled
// here; installing any of them in production changes this inventory.
var sp238ConditionalRegistrations = map[string]string{
	"../../factory/processing/drwaEmergencySources.go installDRWAEmergencyCaller: SetConditionalEmergencyCarrierOutcome(routes.Outcome)":                                                "emergency native sources (unassigned in production)",
	"../../factory/processing/drwaEmergencySources.go installDRWAEmergencyCaller: SetDriverOperation(routes.Function)":                                                                  "emergency native sources (unassigned in production)",
	"emergencyRouteInstall.go InstallEmergencyOutcomeRoute(classification *MetaClassification,): SetEmergencyCarrierOutcome(outcome)":                                                   "selected emergency route (no production constructor)",
	"emergencyRouteInstall.go InstallEmergencySourceRoute(builtIns vmcommon.BuiltInFunctionContainer,): SetDriverOperation(EmergencyStageFunctionName)":                                 "selected emergency route (no production constructor); funds emergencyReplication.go stageTokenPrepaid",
	"rootGasPhaseAck.go InstallRootGasPhaseAckOutcome(classification *MetaClassification, outcome *RootGasPhaseAckOutcome): SetCarrierOutcome(RootNativeReplicaFunctionName)":           "root gas phase ACK (AttachDRWARootPhaseAck has no production caller)",
	"rootGasPhaseOwner.go InstallRootGasPhaseOwner(classification *MetaClassification, owner *RootGasPhaseOwner): SetSelectedTransitionDriverOperation(RootGasAdvanceFunctionName)":     "root gas phase (AttachDRWARootGasPhase has no production caller)",
	"rootGasPhaseOwner.go InstallRootGasPhaseOwner(classification *MetaClassification, owner *RootGasPhaseOwner): SetSelectedTransitionDriverOperation(RootGasRetryFunctionName)":       "root gas phase (AttachDRWARootGasPhase has no production caller)",
	"rootGasPhaseOwner.go InstallRootGasPhaseOwner(classification *MetaClassification, owner *RootGasPhaseOwner): SetSelectedTransitionDriverOperation(RootGasStartFunctionName)":       "root gas phase (AttachDRWARootGasPhase has no production caller)",
	"rootPaidAckCarrier.go InstallRootPaidAckCarrier(classification *MetaClassification, carrier *RootPaidAckCarrier): SetSelectedTransitionDriverOperation(RootAckCreditFunctionName)": "root paid ACK carrier (InstallRootPaidAckCarrier has no production caller)",
}

// sp238AssertTypedPreOpenInventory is called by the SP2-38 inventory test.
func sp238AssertTypedPreOpenInventory(t *testing.T, all []string) {
	t.Helper()
	inventory := sp238TypedPreOpenInventory(t, nil)
	// Every owner method is classified, so a new accepting method cannot
	// stay outside section 1 by its name.
	classifiedMethods := map[string]bool{}
	for name := range sp238FundingMethodAccepts {
		classifiedMethods[name] = true
	}
	require.Equal(t, sp238Keys(classifiedMethods), inventory.fundingMethods)
	require.Equal(t, sp238TypedAccepts, sp238Keys(inventory.accepts))
	// Sections 2 and 3 by type equal their spelled lists: no accumulator
	// change and no admin-effect opening is hidden from them.
	classifiedAccumulator := map[string]bool{}
	for name := range sp238AccumulatorMethodWrites {
		classifiedAccumulator[name] = true
	}
	require.Equal(t, sp238Keys(classifiedAccumulator), inventory.accumulatorMethods)
	spelled := map[string]bool{}
	for pattern, method := range map[string]string{`\.open\.Add\(`: "Add", `\.open\.Initialize\(`: "Initialize",
		`\.open\.Remove\(`: "Remove", `\.effects\.Add\(`: "Add", `\.effects\.Remove\(`: "Remove",
		`\.Effects\.Initialize\(`: "Initialize"} {
		for _, site := range sp238ProductSites(t, pattern) {
			spelled[site+" "+method] = true
		}
	}
	require.Equal(t, sp238Keys(spelled), sp238Keys(inventory.accumulator))
	require.Equal(t, sp238ProductSites(t, `[Ee]ffects\.Open\(`), sp238Keys(inventory.adminOpens))
	require.Equal(t, []string{"carrierEmergencyReserve.go AcceptEmergencyReserve", "carrierFunding.go Accept"},
		sp238Keys(inventory.ownerAccepts))
	require.Equal(t, []string{
		"dispatchExtensions.go SetCarrierOutcome", "dispatchExtensions.go SetConditionalEmergencyCarrierOutcome",
		"dispatchExtensions.go SetDriverOperation", "dispatchExtensions.go SetPhaseDriverOperations",
		"dispatchExtensions.go SetSelectedTransitionDriverOperation",
		"emergencyRouteInstall.go SetEmergencyCarrierOutcome", "leaseOperations.go SetLeaseOperation",
	}, sp238Keys(inventory.writers))
	classified := map[string]bool{}
	for site := range sp238DefaultRegistrations {
		require.NotContains(t, sp238ConditionalRegistrations, site)
		classified[site] = true
	}
	for site := range sp238ConditionalRegistrations {
		classified[site] = true
	}
	require.Equal(t, sp238Keys(classified), sp238Keys(inventory.registrations))
	// The conditional operations are outside the default lists, and the
	// default constant registrations are inside them.
	listed := map[string]bool{}
	for _, name := range append(append([]string(nil), all...), MetachainCarrierFunctionNames()...) {
		listed[name] = true
	}
	for _, name := range []string{EmergencyStageFunctionName, RootGasStartFunctionName, RootGasAdvanceFunctionName,
		RootGasRetryFunctionName, RootAckCreditFunctionName, EmergencyHeadCarrierFunction} {
		require.False(t, listed[name], name)
	}
	for _, name := range []string{vm.DRWAActivationFunction, vm.DRWASetupOpenFunction, vm.DRWASetupSealFunction,
		AdminEffectFunctionName, SetupPhaseFunctionName, LifecycleSealFunctionName, SetupPhaseOpenFunctionName,
		SetupPhaseRedriveFunctionName, LifecycleSealRedriveFunctionName} {
		require.True(t, listed[name], name)
	}
	for _, name := range PhaseDriverFunctionNames() {
		require.True(t, listed[name], name)
	}
}

// The F6 sentinel: an acceptance through a renamed holder and a new
// registration are found by type though no spelling the name inventory
// matches is present.
func TestQualSP238TypedPreOpenInventoryFindsUnspelledSites(t *testing.T) {
	hostile := []byte("package drwa\n\nfunc sp238HostileAccept(r *emergencyReplication) {\n\tholder := r.funding\n\t_, _ = holder.Accept(\"x\", nil, 1, 1)\n}\n\n" +
		"func sp238HostileDriver(m *MetaClassification) error {\n\treturn m.SetDriverOperation(\"DRWAHostile\", nil)\n}\n\n" +
		"func sp238HostileAccumulator(a *AdminEffects) error {\n\tcounter := a.open\n\treturn counter.Add(nil, nil, nil)\n}\n")
	require.NotRegexp(t, `[Ff]unding\.(Accept|accept)\(|\.open\.Add\(|\.effects\.Add\(`, string(hostile))
	inventory := sp238TypedPreOpenInventory(t, map[string][]byte{"sp238_hostile_sentinel.go": hostile})
	require.True(t, inventory.accepts["sp238_hostile_sentinel.go sp238HostileAccept(r *emergencyReplication)"])
	require.True(t, inventory.accumulator["sp238_hostile_sentinel.go sp238HostileAccumulator(a *AdminEffects) Add"])
	require.True(t, inventory.registrations["sp238_hostile_sentinel.go sp238HostileDriver(m *MetaClassification): SetDriverOperation(\"DRWAHostile\")"])
}
