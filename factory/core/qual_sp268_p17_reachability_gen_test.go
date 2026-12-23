package core

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
)

// SP2-68 generated reachability (Plan L435/L576, Part A L6357-6365, Security
// and Qualification Specification P17): each generator below reads PRODUCTION
// source with go/parser and returns the identity of every entry of one layer
// that can reach a token effect or protected state. The identities are compared
// with the curated classification (qual_sp268_p17_reachability_test.go); an
// identity without a classification fails the run. These are source
// inventories, not runtime dominance proofs. A row's test declaration is
// only a reference until the behavior and its independent receipt are reviewed.

// qualSP268Source reads files of one root. The overlay replaces a file's
// bytes, for the sentinel's hostile-source cases.
type qualSP268Source struct {
	roots   map[string]string
	overlay map[string][]byte
}

func qualSP268VMGoRoot() string {
	pc := reflect.ValueOf(wasmConfig.MakeGasMapForTests).Pointer()
	file, _ := runtime.FuncForPC(pc).FileLine(pc)
	return filepath.Dir(filepath.Dir(file))
}

func newQualSP268Source() *qualSP268Source {
	return &qualSP268Source{roots: map[string]string{
		"node":     filepath.Join("..", ".."),
		"vmgo":     qualSP268VMGoRoot(),
		"vmcommon": qualP17BuiltinSourceDirectory(),
	}, overlay: map[string][]byte{}}
}

func (s *qualSP268Source) with(root, rel string, raw []byte) *qualSP268Source {
	overlay := make(map[string][]byte, len(s.overlay)+1)
	for key, value := range s.overlay {
		overlay[key] = value
	}
	overlay[root+"/"+rel] = raw
	return &qualSP268Source{roots: s.roots, overlay: overlay}
}

func (s *qualSP268Source) read(root, rel string) ([]byte, error) {
	if raw, exists := s.overlay[root+"/"+rel]; exists {
		return raw, nil
	}
	base, exists := s.roots[root]
	if !exists {
		return nil, fmt.Errorf("unknown root %s", root)
	}
	return os.ReadFile(filepath.Join(base, rel))
}

// production lists the non-test Go files under dir (relative to root),
// skipping test support, mocks and the disabled stand-ins, as SP2-25's
// token-effect walk does. recursive=false lists dir only.
func (s *qualSP268Source) production(root, dir string, recursive bool) ([]string, error) {
	base := s.roots[root]
	var files []string
	start := filepath.Join(base, dir)
	err := filepath.WalkDir(start, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path != start && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return err
		}
		relative := filepath.ToSlash(strings.TrimPrefix(path, base+string(filepath.Separator)))
		if entry.IsDir() {
			if path != start && !recursive {
				return filepath.SkipDir
			}
			name := entry.Name()
			switch {
			case name == ".git" || name == "testscommon" || name == "integrationTests" || name == "scripts" || name == "docker",
				name == "mock" || name == "mocks" || name == "disabled" || name == "testdata" || name == "testcommon",
				relative == "cmd/assessment":
				if path != start {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if strings.HasSuffix(relative, ".go") && !strings.HasSuffix(relative, "_test.go") {
			files = append(files, relative)
		}
		return nil
	})
	for key := range s.overlay {
		parts := strings.SplitN(key, "/", 2)
		inDir := dir == "." || strings.HasPrefix(parts[1], dir+"/")
		if parts[0] == root && inDir && (recursive || !strings.Contains(strings.TrimPrefix(parts[1], dir+"/"), "/")) && !strings.HasSuffix(parts[1], "_test.go") {
			files = append(files, parts[1])
		}
	}
	sort.Strings(files)
	unique := files[:0]
	for i, file := range files {
		if i == 0 || files[i-1] != file {
			unique = append(unique, file)
		}
	}
	return unique, err
}

func (s *qualSP268Source) parse(root, rel string) (*ast.File, error) {
	raw, err := s.read(root, rel)
	if err != nil {
		return nil, err
	}
	return parser.ParseFile(token.NewFileSet(), rel, raw, 0)
}

// qualSP268Callee is the selector name of a call (x.y.Name(...)) or the
// identifier of a plain call (Name(...)).
func qualSP268Callee(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

func qualSP268FuncName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	return qualSP268TypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
}

func qualSP268TypeName(x ast.Expr) string {
	switch n := x.(type) {
	case *ast.StarExpr:
		return "*" + qualSP268TypeName(n.X)
	case *ast.Ident:
		return n.Name
	case *ast.IndexExpr:
		return qualSP268TypeName(n.X)
	}
	return fmt.Sprintf("%T", x)
}

// qualSP268CallSites returns file:function:method for every call whose callee
// name is watched, in the production files of the given directories.
func qualSP268CallSites(s *qualSP268Source, root string, dirs []string, recursive bool, watched map[string]bool) ([]string, error) {
	var occurrences []string
	for _, dir := range dirs {
		files, err := s.production(root, dir, recursive)
		if err != nil {
			return nil, err
		}
		for _, rel := range files {
			raw, err := s.read(root, rel)
			if err != nil {
				return nil, err
			}
			found := false
			for name := range watched {
				found = found || strings.Contains(string(raw), name)
			}
			if !found {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), rel, raw, 0)
			if err != nil {
				return nil, err
			}
			for _, declaration := range file.Decls {
				fn, isFunction := declaration.(*ast.FuncDecl)
				if !isFunction || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if call, isCall := n.(*ast.CallExpr); isCall {
						if name := qualSP268Callee(call); watched[name] {
							occurrences = append(occurrences, rel+":"+qualSP268FuncName(fn)+":"+name+qualSP268CallDetail(name, call))
						}
					}
					return true
				})
			}
		}
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// qualSP268CallDetail adds the argument that decides a system call's reach:
// whether a Transfer carries call data (a destination built-in or call) and
// which destination ExecuteOnDestContext addresses.
func qualSP268CallDetail(name string, call *ast.CallExpr) string {
	switch {
	case name == "Transfer" && len(call.Args) == 5:
		if ident, isIdent := call.Args[3].(*ast.Ident); isIdent && ident.Name == "nil" {
			return "[data=nil]"
		}
		return "[data=" + types.ExprString(call.Args[3]) + "]"
	case name == "ExecuteOnDestContext" && len(call.Args) == 4:
		return "[destination=" + types.ExprString(call.Args[0]) + "]"
	}
	return ""
}

func qualSP268Keys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Layer system_contracts: every contract the system SC factory registers.
func qualSP268SystemContracts(s *qualSP268Source) ([]string, error) {
	file, err := s.parse("node", "vm/factory/systemSCFactory.go")
	if err != nil {
		return nil, err
	}
	var occurrences []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, isCall := n.(*ast.CallExpr)
		if !isCall || qualP17Expr(call.Fun) != "scf.systemSCsContainer.Add" || len(call.Args) != 2 {
			return true
		}
		occurrences = append(occurrences, qualP17Expr(call.Args[0]))
		return true
	})
	if len(occurrences) == 0 {
		return nil, fmt.Errorf("no system contract registrations")
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// The SystemEI methods through which a system contract can cause a token or
// account effect outside its own storage (vm/interface.go SystemEI).
var qualSP268SystemEffectMethods = map[string]bool{
	"ExecuteOnDestContext": true, "ProcessBuiltInFunction": true, "Transfer": true, "SendGlobalSettingToAll": true,
	"SetStorageForAddress": true, "DeploySystemSC": true, "SetOwnerOperatingOnAccount": true, "UpdateCodeDeployerAddress": true,
}

// Layer system_sc_effects: every system-contract call site of those methods.
// The vmContext (eei.go) and the DRWA public-call boundary implement them and
// are the classified boundary itself, not callers.
func qualSP268SystemEffects(s *qualSP268Source) ([]string, error) {
	sites, err := qualSP268CallSites(s, "node", []string{"vm/systemSmartContracts"}, false, qualSP268SystemEffectMethods)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, site := range sites {
		if strings.HasPrefix(site, "vm/systemSmartContracts/eei.go:") {
			continue
		}
		out = append(out, site)
	}
	return out, nil
}

// The VM entry points: a contract execution begins at one of these calls.
var qualSP268VMEntryMethods = map[string]bool{"RunSmartContractCall": true, "RunSmartContractCreate": true}

// Layer vm_entry_sites: every node production call that starts a VM execution.
func qualSP268VMEntries(s *qualSP268Source) ([]string, error) {
	return qualSP268CallSites(s, "node", []string{"."}, true, qualSP268VMEntryMethods)
}

// Layer wasm_vm_builtin_sites: every call of the blockchain hook's built-in
// dispatch inside the pinned wasm VM. The hook is the node's
// BlockChainHookImpl (classified dispatch).
func qualSP268WasmBuiltinSites(s *qualSP268Source) ([]string, error) {
	return qualSP268CallSites(s, "vmgo", []string{"vmhost"}, true, map[string]bool{"ProcessBuiltInFunction": true})
}

// Layer tx_type_routes: every case of the transaction-type switches of the
// transaction and smart-contract-result processors.
func qualSP268TxTypeRoutes(s *qualSP268Source) ([]string, error) {
	var occurrences []string
	for _, rel := range []string{
		"process/transaction/shardProcess.go", "process/transaction/metaProcess.go",
		"process/smartContract/process.go", "process/smartContract/processorV2/processV2.go",
	} {
		file, err := s.parse("node", rel)
		if err != nil {
			return nil, err
		}
		for _, declaration := range file.Decls {
			fn, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction || fn.Body == nil {
				continue
			}
			var caseErr error
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				stmt, isSwitch := n.(*ast.SwitchStmt)
				if !isSwitch || stmt.Tag == nil {
					return true
				}
				tag := qualP17Expr(stmt.Tag)
				if tag != "txType" && tag != "scrType" && tag != "dstTxType" {
					return true
				}
				for _, item := range stmt.Body.List {
					clause := item.(*ast.CaseClause)
					labels := []string{"default"}
					if clause.List != nil {
						labels = labels[:0]
						for _, label := range clause.List {
							labels = append(labels, qualP17Expr(label))
						}
					}
					for _, label := range labels {
						if strings.Contains(label, "UNCLASSIFIED_") {
							caseErr = fmt.Errorf("unsupported case label in %s", rel)
						}
						occurrences = append(occurrences, rel+":"+qualSP268FuncName(fn)+":"+label)
					}
				}
				return true
			})
			if caseErr != nil {
				return nil, caseErr
			}
		}
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// Layer api_routes: every endpoint (path, method) the REST groups declare.
func qualSP268APIRoutes(s *qualSP268Source) ([]string, error) {
	files, err := s.production("node", "api/groups", false)
	if err != nil {
		return nil, err
	}
	var occurrences []string
	for _, rel := range files {
		file, err := s.parse("node", rel)
		if err != nil {
			return nil, err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			literal, isLiteral := n.(*ast.CompositeLit)
			if !isLiteral {
				return true
			}
			var path, method string
			for _, element := range literal.Elts {
				pair, isPair := element.(*ast.KeyValueExpr)
				if !isPair {
					continue
				}
				switch qualP17Expr(pair.Key) {
				case "Path":
					path = qualP17Expr(pair.Value)
				case "Method":
					method = qualP17Expr(pair.Value)
				}
			}
			if path != "" && method != "" {
				occurrences = append(occurrences, rel+":"+path+":"+method)
			}
			return true
		})
	}
	if len(occurrences) == 0 {
		return nil, fmt.Errorf("no API endpoints")
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// Layer drwa_named_builtins: the DRWA-owned built-in names the public
// admission recognises by name (AdmitBuiltIn and builtInIdentifiers in
// process/drwa/nativeClassification.go).
func qualSP268DRWANamedBuiltins(s *qualSP268Source) ([]string, error) {
	file, err := s.parse("node", "process/drwa/nativeClassification.go")
	if err != nil {
		return nil, err
	}
	var occurrences []string
	for _, declaration := range file.Decls {
		fn, isFunction := declaration.(*ast.FuncDecl)
		if !isFunction || fn.Body == nil || (fn.Name.Name != "AdmitBuiltIn" && fn.Name.Name != "builtInIdentifiers") {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			binary, isBinary := n.(*ast.BinaryExpr)
			if isBinary && binary.Op == token.EQL && qualP17Expr(binary.X) == "input.Function" {
				occurrences = append(occurrences, qualP17Expr(binary.Y))
			}
			return true
		})
	}
	if len(occurrences) == 0 {
		return nil, fmt.Errorf("no DRWA-named built-ins")
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// The layers already generated by T10 / SP2-25 are composed here with their
// own generators and the reviewed inventory_01 classification.
func qualSP268SystemDispatch(s *qualSP268Source) ([]string, error) {
	raw, err := s.read("node", "vm/systemSmartContracts/esdt.go")
	if err != nil {
		return nil, err
	}
	entries, err := qualP17Dispatch(raw)
	if err != nil {
		return nil, err
	}
	var occurrences []string
	for expression := range entries {
		occurrences = append(occurrences, expression)
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

func qualSP268PublicTokenMutations(s *qualSP268Source) ([]string, error) {
	file, err := s.parse("node", "vm/systemSmartContracts/drwaPublicCall.go")
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool)
	for _, declaration := range file.Decls {
		fn, isFunction := declaration.(*ast.FuncDecl)
		if !isFunction || fn.Name.Name != "drwaPublicTokenMutation" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if clause, isClause := n.(*ast.CaseClause); isClause {
				for _, label := range clause.List {
					set[qualP17Expr(label)] = true
				}
			}
			return true
		})
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("missing drwaPublicTokenMutation")
	}
	return qualSP268Keys(set), nil
}

// qualSP268BuiltinCreatorFile is the loaded vm-common file that registers
// the built-ins, relative to the "vmcommon" root.
func qualSP268BuiltinCreatorFile() string {
	pc := reflect.ValueOf(nativeBuiltins.NewBuiltInFunctionsCreator).Pointer()
	source, _ := runtime.FuncForPC(pc).FileLine(pc)
	rel, _ := filepath.Rel(qualP17BuiltinSourceDirectory(), source)
	return filepath.ToSlash(rel)
}

func qualSP268LoadedBuiltins(s *qualSP268Source) ([]string, error) {
	raw, err := s.read("vmcommon", qualSP268BuiltinCreatorFile())
	if err != nil {
		return nil, err
	}
	entries, err := qualP17Registrations(raw)
	if err != nil {
		return nil, err
	}
	var occurrences []string
	for expression := range entries {
		occurrences = append(occurrences, expression)
	}
	sort.Strings(occurrences)
	return occurrences, nil
}

// qualSP268DriverConstants resolves the driver-name expressions installed by
// SetDriverOperation and SetSelectedTransitionDriverOperation call sites.
// Other expressions stay verbatim for comparison with the reviewed rows.
var qualSP268DriverConstants = map[string]string{
	"drwa.SetupPhaseOpenFunctionName":       drwa.SetupPhaseOpenFunctionName,
	"drwa.SetupPhaseRedriveFunctionName":    drwa.SetupPhaseRedriveFunctionName,
	"drwa.LifecycleSealRedriveFunctionName": drwa.LifecycleSealRedriveFunctionName,
}

// Layer drwa_meta_endpoints: every DRWA-owned function name a transaction or
// result can address to the metachain ESDT system contract outside the
// contract's own dispatch: the lease-bound operations, the driver operations
// (registration, phase and both driver-registration APIs in production code)
// and the carrier callback.
func qualSP268DRWAMetaEndpoints(s *qualSP268Source) ([]string, error) {
	var occurrences []string
	for _, name := range vm.DRWALeaseOperationFunctions() {
		occurrences = append(occurrences, "lease:"+name)
	}
	for _, name := range drwa.RegistrationDriverFunctionNames() {
		occurrences = append(occurrences, "driver:"+name)
	}
	for _, name := range drwa.PhaseDriverFunctionNames() {
		occurrences = append(occurrences, "driver:"+name)
	}
	occurrences = append(occurrences, "callback:callBack")
	for _, dir := range []string{"factory/processing", "process/drwa"} {
		files, err := s.production("node", dir, false)
		if err != nil {
			return nil, err
		}
		for _, rel := range files {
			raw, err := s.read("node", rel)
			if err != nil {
				return nil, err
			}
			if !strings.Contains(string(raw), "SetDriverOperation(") &&
				!strings.Contains(string(raw), "SetSelectedTransitionDriverOperation(") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), rel, raw, 0)
			if err != nil {
				return nil, err
			}
			var ranges []*ast.RangeStmt
			ast.Inspect(file, func(n ast.Node) bool {
				if r, isRange := n.(*ast.RangeStmt); isRange {
					ranges = append(ranges, r)
				}
				call, isCall := n.(*ast.CallExpr)
				if !isCall {
					return true
				}
				method := qualSP268Callee(call)
				if method != "SetDriverOperation" && method != "SetSelectedTransitionDriverOperation" {
					return true
				}
				if (method == "SetDriverOperation" && len(call.Args) != 2) ||
					(method == "SetSelectedTransitionDriverOperation" && len(call.Args) != 3) {
					return true
				}
				if _, isSelector := call.Fun.(*ast.SelectorExpr); !isSelector {
					return true
				}
				names := []string{types.ExprString(call.Args[0])}
				if ident, isIdent := call.Args[0].(*ast.Ident); isIdent {
					for _, r := range ranges {
						value, bound := r.Value.(*ast.Ident)
						literal, overLiteral := r.X.(*ast.CompositeLit)
						if bound && overLiteral && value.Name == ident.Name && r.Pos() <= call.Pos() && call.End() <= r.End() {
							names = names[:0]
							for _, element := range literal.Elts {
								names = append(names, types.ExprString(element))
							}
						}
					}
				}
				for _, name := range names {
					if resolved, known := qualSP268DriverConstants[name]; known {
						name = resolved
					}
					occurrences = append(occurrences, "driver:"+name)
				}
				return true
			})
		}
	}
	sort.Strings(occurrences)
	return occurrences, nil
}
