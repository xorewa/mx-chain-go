package drwa

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// F09 (Part A L3131-3134): "Initial protected mint/create credits only the
// designated supply origin. During SETUP, holder forward transfer remains
// denied. Complete setup readiness, sealing and OPEN before a separate
// ordinary DRWA transfer can deliver units to an investor … Issuance and
// investor delivery are separate operations."
//
// The protected operations are SP2-49's; their interfaces are defined in
// this package and named here:
//
//	newSupplyNativeOperation(args, name)   // supplyNativeOperation.go
//	  for ESDTLocalMint, ESDTLocalBurn, ESDTNFTCreate, ESDTNFTAddQuantity,
//	  ESDTNFTBurn — the protected single-origin supply path
//	newRouteNativeOperation(args, name, …) // routeAdmission.go
//	  the protected transfer route an investor delivery needs
//
// Owner entry 204 approved implementing and qualifying exactly the
// experimental first plain gated-direct FT P1 and origin-only SETUP supply
// P3; positive admission stays closed until every actual native prerequisite
// is independently qualified, and the F09 standing assertions remain.
//
// This gate replaces the former absence check
// (TestQualSP238F09NoProtectedSupplyOrRouteOperationIsInstalled) and keeps
// all of it that still holds: every protected construction in product code
// is in a pinned inventory, and none of them can be reached while positive
// admission is closed. Its three parts run together, here and in the
// lifecycle catalogue:
//
//   - construction_census: every use of either constructor in any non-test Go
//     file of the node is identified by repository path, enclosing function,
//     complete call (normalized go/printer form) and the ordered guard calls
//     that precede it in that function (go/ast source order), and must equal
//     one pinned site exactly. An added, removed or moved construction, a
//     changed argument, and a removed, reordered or bypassed guard call
//     before the construction fail. Layout alone does not.
//   - held_prerequisites: no product code sets an owner field that holds a
//     site whose state is "held" or "not installed".
//   - installed_needs_positive_order_proof: a site may be "installed" only if
//     it names its joined positive F09 order proof and that test exists.
//
// Carry F09-POSITIVE-ORDER: the positive joined F09 order proof (first
// credit to the origin only, readiness, seal and OPEN, then a separate
// delivery, on one token through the installed owner) is a blocking
// requirement BEFORE positive admission, never after: it must exist, and be
// reviewed, as part of the admission decision. This gate enforces that
// mechanically. Setting any held owner field, or changing a site's state to
// "installed", fails with a message naming F09-POSITIVE-ORDER, until that
// proof test is added and the site's pinned state names it, in the same
// change. Its receivers are the rows that supply the missing owners:
// nativeFirstSupplyIngress.resources, .policy and .programme
// (nativeInitialSupplyIngress.go L102-104) for P3, and
// nativeDirectPositionContext.bounds (nativeDirectPositionContext.go L24)
// for the P1 holder route. While positive admission is closed, F09 holds
// because no issuance or delivery can happen in product:
// TestQualF09JoinedTokenHeldInEveryPhase drives one registered token through
// readiness, seal and OPEN and shows the installed P3 owner and P1 holder
// route refusing at their hold in every phase. The component tests of F09's
// elements are in qual_sp238_f09_order_shown_test.go. Every other native
// token function is still refused for a regulated token on a product shard
// node (Lane S, factory/processing TestQualSP238SPreOpenShardOperationInventory).
func TestQualF09ConstructionCensusAndHeldPrerequisiteGate(t *testing.T) {
	t.Run("construction_census", f09ConstructionCensusGate)
	t.Run("held_prerequisites", f09HeldPrerequisitesGate)
	t.Run("installed_needs_positive_order_proof", f09InstalledNeedsPositiveOrderProof)
}

const f09PositiveOrderCarry = "F09-POSITIVE-ORDER: positive admission requires the joined positive F09 order proof first " +
	"(first credit to the supply origin only, readiness, seal and OPEN, then a separate delivery, on one token through the installed owner). " +
	"Add that proof test and set the site's pinned census state to installed naming it, in the same change"

// f09Site is one pinned construction. state is "held" (an entry 204 site
// reachable up to its positive-admission hold), "not installed" (its owner
// arguments are never supplied in product) or "installed" (requires proof,
// the name of its joined positive F09 order test). heldBy are the owner
// fields whose absence holds it.
type f09Site struct {
	path, function, call string
	guards               []string
	state, detail, proof string
	heldBy               []string
}

// f09SiteIdentity is what the census observes for one construction.
type f09SiteIdentity struct {
	path, function, call string
	guards               []string
}

func f09PinnedSites() []f09Site {
	payable := func(sender, recipient string) string {
		return " func(_ vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {" +
			"\n\treturn &directHolderPayability{o.args.Payable, bytes.Clone(" + sender + "), bytes.Clone(" + recipient + ")}, nil" +
			"\n})"
	}
	return []f09Site{
		{
			path: "process/drwa/nativeInitialSupplyOwner.go", function: "(*NativeDirectHolderOwner).executeInitialSetupSupply",
			call:   "newSupplyNativeOperation(builtins, body.function)",
			guards: f09PinnedGuards["executeInitialSetupSupply"],
			state:  "held", detail: "entry 204 P3 origin-only SETUP supply; positive admission held: the product supply ingress has no resource, action-policy or programme owner",
			heldBy: []string{"nativeFirstSupplyIngress.resources", "nativeFirstSupplyIngress.policy", "nativeFirstSupplyIngress.programme"},
		},
		{
			path: "process/drwa/directHolderNativeOwner.go", function: "(*NativeDirectHolderOwner).ExecuteOriginal",
			call:   "newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer," + payable("tx.SndAddr", "tx.RcvAddr"),
			guards: f09PinnedGuards["ExecuteOriginal"],
			state:  "held", detail: "entry 204 P1 same-shard plain FT holder route; positive admission held: the product position context has no position-bounds owner",
			heldBy: []string{"nativeDirectPositionContext.bounds"},
		},
		{
			path: "process/drwa/nativeDirectFTSource.go", function: "(*NativeDirectHolderOwner).executeOriginalDirectFTSource",
			call:   "newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer," + payable("tx.SndAddr", "tx.RcvAddr"),
			guards: f09PinnedGuards["executeOriginalDirectFTSource"],
			state:  "not installed", detail: "present, not installed: requires DirectSource and ValueFunding",
			heldBy: []string{"ArgsNativeDirectHolderOwner.DirectSource", "ArgsNativeDirectHolderOwner.ValueFunding"},
		},
		{
			path: "process/drwa/nativeDirectFTRecipientCredit.go", function: "(*NativeDirectHolderOwner).executeNativeDirectFTRecipientCredit",
			call:   "newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer," + payable("input.CallerAddr", "input.RecipientAddr"),
			guards: f09PinnedGuards["executeNativeDirectFTRecipientCredit"],
			state:  "not installed", detail: "present, not installed: requires RecipientSourceEffect and RecipientResources",
			heldBy: []string{"ArgsNativeDirectHolderOwner.RecipientSourceEffect", "ArgsNativeDirectHolderOwner.RecipientResources"},
		},
		{
			path: "process/drwa/nativeDirectFTRefundPosition.go", function: "(*NativeDirectHolderOwner).creditNativeDirectFTSourceRefund",
			call:   "newRouteNativeOperation(builtins, core.BuiltInFunctionESDTTransfer," + payable("source.destination", "source.roles.Sender"),
			guards: f09PinnedGuards["creditNativeDirectFTSourceRefund"],
			state:  "not installed", detail: "present, not installed: canonical source terminal resources and refund position binding are not supplied by product construction",
			heldBy: []string{"ArgsNativeDirectHolderOwner.SourceTerminalResources"},
		},
		{
			path: "process/drwa/directHolderNativeOwner.go", function: "(*NativeDirectHolderOwner).executeOriginalBatch",
			call:   "newRouteNativeOperation(builtins, selected.function," + payable("tx.SndAddr", "selected.destination"),
			guards: f09PinnedGuards["executeOriginalBatch"],
			state:  "not installed", detail: "present, not installed: requires SP2-47 BatchSource",
			heldBy: []string{"ArgsNativeDirectHolderOwner.BatchSource", "ArgsNativeDirectHolderOwner.BatchMaxLegs", "ArgsNativeDirectHolderOwner.BatchMaxAmountBytes"},
		},
	}
}

var f09ConstructorNames = map[string]bool{"newSupplyNativeOperation": true, "newRouteNativeOperation": true}

// f09ProductFiles visits every non-test Go file of the node whose content
// passes want, with its path relative to the repository root.
func f09ProductFiles(t *testing.T, want func([]byte) bool, visit func(rel string, raw []byte)) {
	t.Helper()
	require.NoError(t, filepath.WalkDir("../..", func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !want(raw) {
			return nil
		}
		rel, err := filepath.Rel("../..", path)
		if err != nil {
			return err
		}
		visit(filepath.ToSlash(rel), raw)
		return nil
	}))
}

// f09Print prints a node in normalized go/printer form: without the source
// positions, so layout alone does not change it.
func f09Print(t *testing.T, node ast.Node) string {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, printer.Fprint(&out, token.NewFileSet(), node))
	return out.String()
}

func f09FunctionName(t *testing.T, decl ast.Decl) string {
	t.Helper()
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return "<package scope>"
	}
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		return "(" + f09Print(t, fn.Recv.List[0].Type) + ")." + fn.Name.Name
	}
	return fn.Name.Name
}

// f09Guards lists, in go/ast source order, the calls of decl that start
// before position before: every method call and every call of a function of
// this package, by its printed callee, and every check.IfNil with its
// argument. Calls of other packages' functions and of builtins and type
// conversions are not listed.
func f09Guards(t *testing.T, file *ast.File, decl ast.Decl, before token.Pos) []string {
	t.Helper()
	packages := map[string]bool{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		require.NoError(t, err)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		packages[name] = true
	}
	builtins := map[string]bool{"len": true, "cap": true, "append": true, "make": true, "new": true, "copy": true, "delete": true,
		"panic": true, "recover": true, "clear": true, "min": true, "max": true, "string": true, "byte": true, "int": true,
		"uint32": true, "uint64": true, "int64": true}
	var guards []string
	ast.Inspect(decl, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || call.Pos() >= before {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if !builtins[fun.Name] {
				guards = append(guards, fun.Name)
			}
		case *ast.SelectorExpr:
			if pkg, isIdent := fun.X.(*ast.Ident); isIdent && packages[pkg.Name] {
				if pkg.Name == "check" && fun.Sel.Name == "IfNil" && len(call.Args) == 1 {
					guards = append(guards, "check.IfNil("+f09Print(t, call.Args[0])+")")
				}
				return true
			}
			guards = append(guards, f09Print(t, fun))
		}
		return true
	})
	return guards
}

// f09Census observes every constructor use in product code, and the files
// that define the constructors.
func f09Census(t *testing.T) (sites []f09SiteIdentity, definitions []string) {
	t.Helper()
	fset := token.NewFileSet()
	f09ProductFiles(t, func(raw []byte) bool { return bytes.Contains(raw, []byte("NativeOperation")) }, func(rel string, raw []byte) {
		parsed, err := parser.ParseFile(fset, rel, raw, parser.SkipObjectResolution)
		require.NoError(t, err, rel)
		for _, decl := range parsed.Decls {
			function := f09FunctionName(t, decl)
			fn, isFunc := decl.(*ast.FuncDecl)
			if isFunc && fn.Recv == nil && f09ConstructorNames[fn.Name.Name] {
				definitions = append(definitions, rel)
			}
			called := map[*ast.Ident]bool{}
			ast.Inspect(decl, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name *ast.Ident
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					name = fun
				case *ast.SelectorExpr:
					name = fun.Sel
				}
				if name != nil && f09ConstructorNames[name.Name] {
					called[name] = true
					sites = append(sites, f09SiteIdentity{path: rel, function: function, call: f09Print(t, call),
						guards: f09Guards(t, parsed, decl, call.Pos())})
				}
				return true
			})
			ast.Inspect(decl, func(node ast.Node) bool {
				id, ok := node.(*ast.Ident)
				if !ok || !f09ConstructorNames[id.Name] || called[id] || (isFunc && fn.Recv == nil && fn.Name == id) {
					return true
				}
				sites = append(sites, f09SiteIdentity{path: rel, function: function, call: "reference " + id.Name})
				return true
			})
		}
	})
	return sites, definitions
}

func f09ConstructionCensusGate(t *testing.T) {
	sites, definitions := f09Census(t)
	require.ElementsMatch(t, []string{"process/drwa/supplyNativeOperation.go", "process/drwa/routeAdmission.go"}, definitions,
		"the two interfaces exist and are named above")
	var pinned []f09SiteIdentity
	for _, site := range f09PinnedSites() {
		pinned = append(pinned, f09SiteIdentity{path: site.path, function: site.function, call: site.call, guards: site.guards})
	}
	require.ElementsMatch(t, pinned, sites, "every protected supply or route construction in product code is exactly one pinned site: "+
		"same path, same enclosing function, same complete call, same guard calls before it. A new, moved or changed construction, or a "+
		"changed guard before one, needs its own review and pin; a site becoming reachable needs the positive proof. "+f09PositiveOrderCarry)
}

// f09HeldSetting is one place where product code sets an owner field.
type f09HeldSetting struct{ field, where string }

// f09HeldPrerequisitesGate fails when product code sets an owner field that
// holds a site whose state is not "installed". A field may be set only if
// every pinned site it holds is installed.
func f09HeldPrerequisitesGate(t *testing.T) {
	holds := map[string][]string{}
	for _, site := range f09PinnedSites() {
		for _, field := range site.heldBy {
			if site.state != "installed" {
				holds[field] = append(holds[field], site.path+" "+site.function)
			}
		}
	}
	exported := map[string]bool{}
	for _, site := range f09PinnedSites() {
		for _, field := range site.heldBy {
			if name, found := strings.CutPrefix(field, "ArgsNativeDirectHolderOwner."); found {
				exported[name] = true
			}
		}
	}
	var settings []f09HeldSetting
	// Owner arguments, anywhere in the node.
	fset := token.NewFileSet()
	parsedFiles := 0
	f09ProductFiles(t, func(raw []byte) bool {
		for name := range exported {
			if bytes.Contains(raw, []byte(name)) {
				return true
			}
		}
		return false
	}, func(rel string, raw []byte) {
		parsed, err := parser.ParseFile(fset, rel, raw, parser.SkipObjectResolution)
		require.NoError(t, err, rel)
		parsedFiles++
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && exported[key.Name] {
					settings = append(settings, f09HeldSetting{"ArgsNativeDirectHolderOwner." + key.Name, rel + ": " + f09Print(t, n)})
				}
			case *ast.AssignStmt:
				for _, lhs := range n.Lhs {
					if field, ok := lhs.(*ast.SelectorExpr); ok && exported[field.Sel.Name] {
						settings = append(settings, f09HeldSetting{"ArgsNativeDirectHolderOwner." + field.Sel.Name, rel + ": " + f09Print(t, n)})
					}
				}
			}
			return true
		})
	})
	require.Positive(t, parsedFiles, "the declaring file is among those parsed")

	// The unexported holding owners, in package drwa. Each is built only by
	// its constructor, from setup and holder; any other key, literal or
	// assignment of a field of that name sets the owner. The two listed
	// assignments write fields of the same names of other structures.
	owners := map[string]string{"resources": "nativeFirstSupplyIngress", "policy": "nativeFirstSupplyIngress",
		"programme": "nativeFirstSupplyIngress", "bounds": "nativeDirectPositionContext"}
	constructors := map[string]string{"nativeFirstSupplyIngress": "NewClassifiedNativeInitialSupplyIngress",
		"nativeDirectPositionContext": "NewNativeDirectPositionContext"}
	otherStructures := map[string]bool{
		"process/drwa/nativeInitialSupplyIngress.go (*nativeFirstSupplyIngress).VerifiedInitialSupply: plan.policy, plan.programme = r.policy, r.programme":             true,
		"process/drwa/holderNativeWriterAuthority.go holderWriterPolicyBody: copyBody.owner, copyBody.programme = bytes.Clone(body.owner), bytes.Clone(body.programme)": true,
	}
	seenOther := map[string]bool{}
	literals := map[string]int{}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		rel := "process/drwa/" + file
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		require.NoError(t, err, file)
		for _, decl := range parsed.Decls {
			function := f09FunctionName(t, decl)
			ast.Inspect(decl, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.CompositeLit:
					typ, ok := n.Type.(*ast.Ident)
					if !ok || constructors[typ.Name] == "" {
						return true
					}
					literals[typ.Name]++
					if function != constructors[typ.Name] {
						settings = append(settings, f09HeldSetting{typ.Name + " (literal)", rel + " " + function + ": " + f09Print(t, n)})
					}
					for _, element := range n.Elts {
						keyValue, ok := element.(*ast.KeyValueExpr)
						key, named := ast.Expr(nil), false
						if ok {
							key = keyValue.Key
							_, named = key.(*ast.Ident)
						}
						if !named {
							settings = append(settings, f09HeldSetting{typ.Name + " (unkeyed)", rel + " " + function + ": " + f09Print(t, n)})
							continue
						}
						if name := key.(*ast.Ident).Name; name != "setup" && name != "holder" {
							settings = append(settings, f09HeldSetting{typ.Name + "." + name, rel + " " + function + ": " + f09Print(t, n)})
						}
					}
				case *ast.AssignStmt:
					printed := rel + " " + function + ": " + f09Print(t, n)
					for _, lhs := range n.Lhs {
						field, ok := lhs.(*ast.SelectorExpr)
						if !ok || owners[field.Sel.Name] == "" {
							continue
						}
						if otherStructures[printed] {
							seenOther[printed] = true
							continue
						}
						settings = append(settings, f09HeldSetting{owners[field.Sel.Name] + "." + field.Sel.Name, printed})
					}
				}
				return true
			})
		}
	}
	require.Equal(t, map[string]int{"nativeFirstSupplyIngress": 1, "nativeDirectPositionContext": 1}, literals,
		"each holding owner is built once, by its constructor. "+f09PositiveOrderCarry)
	require.Len(t, seenOther, len(otherStructures), "the listed assignments to other structures are still the ones observed")

	var violations []string
	for _, setting := range settings {
		field := setting.field
		if i := strings.Index(field, " ("); i >= 0 {
			field = field[:i]
		}
		held := holds[field]
		if strings.Contains(setting.field, " (") {
			held = []string{"every site held by " + field}
		}
		if len(held) == 0 && strings.HasPrefix(field, "ArgsNativeDirectHolderOwner.") {
			continue
		}
		if len(held) == 0 {
			held = []string{"no pinned site; the owner is still held"}
		}
		violations = append(violations, fmt.Sprintf("%s is set at %s; it holds %s", setting.field, setting.where, strings.Join(held, ", ")))
	}
	require.Empty(t, violations, f09PositiveOrderCarry)
}

// f09InstalledNeedsPositiveOrderProof checks the pinned states: only "held",
// "not installed" and "installed" exist, and an installed site names its
// joined positive F09 order proof, a test function of this package.
func f09InstalledNeedsPositiveOrderProof(t *testing.T) {
	tests := map[string]bool{}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*_test.go")
	require.NoError(t, err)
	for _, site := range f09PinnedSites() {
		require.Contains(t, []string{"held", "not installed", "installed"}, site.state, site.path+" "+site.function)
		require.NotEmpty(t, site.heldBy, site.path+" "+site.function)
		if site.state != "installed" {
			require.Empty(t, site.proof, "%s %s: a proof names only an installed site", site.path, site.function)
			continue
		}
		require.True(t, strings.HasPrefix(site.proof, "Test"), "%s %s: %s", site.path, site.function, f09PositiveOrderCarry)
		if len(tests) == 0 {
			for _, file := range files {
				parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
				require.NoError(t, err, file)
				for _, decl := range parsed.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
						tests[fn.Name.Name] = true
					}
				}
			}
		}
		require.True(t, tests[site.proof], "%s %s is installed but its proof %s does not exist. %s", site.path, site.function, site.proof, f09PositiveOrderCarry)
	}
}

// f09PinnedGuards are the calls before each construction in its enclosing
// function, in source order, as f09Guards lists them. The positive-admission
// holds are among them: o.initialSupply.InitialSupplyResources (P3),
// o.args.Current.CurrentDirectPositionBinding (P1 holder route), and the
// check.IfNil of the owner arguments of the sites that are not installed.
var f09PinnedGuards = map[string][]string{
	"creditNativeDirectFTSourceRefund": {
		// Round 57: the refund position read's error keeps its class
		// (keepNodeLocalFault); the guard order is otherwise unchanged.
		"o.args.Setup.codec.hasher.Size", "context.IsInterfaceNil", "context.CurrentDirectRefundPositionBinding",
		"validWriteLeafVersion", "keepNodeLocalFault", "o.args.Setup.localStateInBoundary", "o.args.GasSchedule.LatestGasSchedule",
	},
	"ExecuteOriginal": {
		// nodeLocalFault is the N-1 outcome defer (cc674994); it runs on
		// return and admits nothing. Its stopNodeLocal is now the vm
		// propagator vm.DRWAMarkNodeLocal (error classes step 2), which this
		// census does not list, as it lists no vm.* call.
		"nodeLocalFault", "nativeDirectHolderRefusal", "o.selectInitialSetupSupply", "o.executeInitialSetupSupply", "checkNativeValueOriginalShape",
		"sameNativeOriginalRelayer", "auth.Hash", "auth.Hash", "auth.Hash", "auth.NativeSourceAuthorization",
		"sourceAuthorization.MatchesOriginal", "o.args.Setup.args.Coordinator.SelfId", "o.selectedOriginal",
		"o.args.Setup.args.Coordinator.ComputeId", "o.args.Setup.args.Coordinator.SelfId", "o.executeOriginalBatch",
		"o.args.Setup.args.Coordinator.ComputeId", "o.args.Setup.args.Coordinator.SelfId", "o.executeOriginalDirectFTSource",
		"o.args.Holder.NativeHolderPolicy", "check.IfNil(policy)", "check.IfNil(o.args.Current)", "o.args.Setup.localState",
		"policy.directPolicyForAuthenticatedOriginal", "boundary.executeOwned", "op.withWrite", "verifyReadOnlyNativeState",
		"o.args.Current.CurrentDirectPositionBinding", "o.args.GasSchedule.LatestGasSchedule",
	},
	"executeInitialSetupSupply": {
		"check.IfNil(o.initialSupply)", "tx.Value.Sign", "checkNativeValueOriginalShape", "sameNativeOriginalRelayer", "auth.Hash",
		"auth.Hash", "auth.Hash", "auth.NativeSourceAuthorization", "source.MatchesOriginal", "coordinator.SelfId",
		"coordinator.ComputeId", "coordinator.SelfId", "o.args.Source.ArgsParser.ParseCallData", "keepNodeLocalFault",
		"setup.source.EvaluatedHeaderTimeContext", "header.ExecutionCoordinates", "o.args.EnforcedAt", "keepNodeLocalFault",
		"boundary.executeOwned",
		"o.args.Source.ProtoMarshalizer.Marshal", "o.args.Source.ProtoMarshalizer.Unmarshal", "source.MatchesOriginal",
		"coordinator.SelfId", "operation.withWrite", "verifyReadOnlyNativeState", "o.initialSupply.InitialSupplyResources",
		"resources.remainingGas", "decodeFirstSupplyPhysical", "o.initialSupply.VerifiedInitialSupply", "matchFirstSupplyPhysical",
		"source.MatchesOriginal", "coordinator.SelfId", "source.MatchesOriginal", "coordinator.SelfId", "auth.Hash", "auth.Hash",
		"auth.Hash", "sameNativeOriginalRelayer", "check.IfNil(plan.policy)", "check.IfNil(plan.programme)", "cloneDirectInput",
		"setup.localStateInBoundary", "operation.withWrite", "reader.current.withCurrent", "reader.verifyNativeSetupSupplyReadiness",
		"o.args.GasSchedule.LatestGasSchedule",
	},
	"executeNativeDirectFTRecipientCredit": {
		"check.IfNil(o.args.Current)", "check.IfNil(policy)", "o.args.Holder.inputs", "checkNativeValueOriginalShape",
		"effect.record.quantity.Cmp", "new(big.Int).SetBytes", "m.bindsSourceEffect", "coordinator.SelfId", "coordinator.ComputeId",
		"coordinator.ComputeId", "op.withWrite", "verifyReadOnlyNativeState", "o.args.Current.CurrentDirectPositionBinding",
		"validWriteLeafVersion", "directEOA", "o.args.GasSchedule.LatestGasSchedule",
	},
	"executeOriginalBatch": {
		"check.IfNil(o.args.BatchSource)", "o.args.Setup.currentLifecycleInBoundary", "boundary.executeOwned", "op.withWrite",
		"verifyReadOnlyNativeState", "o.args.BatchSource.BindNativeSourceOriginal", "check.IfNil(sourceHost)",
		"currentNativeValueBinding", "withNativeValueOpen", "o.args.GasSchedule.LatestGasSchedule",
	},
	"executeOriginalDirectFTSource": {
		"check.IfNil(o.args.DirectSource)", "check.IfNil(o.args.Current)", "source.Snapshot", "new(big.Int).SetBytes", "quantity.Sign",
		"o.args.Setup.localState", "o.args.Holder.NativeHolderPolicy", "check.IfNil(nativePolicy)",
		"nativePolicy.directPolicyForOriginal", "accounting.readyToReserve", "boundary.executeOwned", "op.withWrite",
		"verifyReadOnlyNativeState", "o.args.Current.CurrentDirectPositionBinding", "o.args.Holder.inputs",
		"current.verifiedNetworkDomain", "reader.current.current.codec.hasher.Size", "o.args.GasSchedule.LatestGasSchedule",
	},
}
