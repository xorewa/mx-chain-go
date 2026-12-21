package drwa

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// F5 (entry 316): the SP2-79 funding-owner census matched the owner's names
// in source text, so a file that reaches the owner only through a field or
// a returned value, without spelling a name, was not listed. This census
// finds the same users by type: a file is a funding user when any of its
// expressions or identifiers has a type built from a type of this package
// whose name the name census already matches (sp279FundingNames). It is a
// source inventory, not a reachability proof.

const sp279DRWAPath = "github.com/multiversx/mx-chain-go/process/drwa"

// sp279FundingNames is the existing name census pattern, unchanged.
var sp279FundingNames = regexp.MustCompile(`CarrierFunding|CarrierPric|CarrierDestinationGas`)

// sp279CensusRoots are the existing name census roots, unchanged.
var sp279CensusRoots = []string{".", "../smartContract", "../transaction", "../block", "../coordinator", "../../vm", "../../factory", "../../node", "../../genesis"}

// sp279BuildContexts together select every production file at least once
// (checked below): each build constraint of these roots in both polarities.
func sp279BuildContexts() []build.Context {
	var contexts []build.Context
	for _, platform := range [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}} {
		for _, tags := range [][]string{nil, {"drwa_d16_qualification", "drwa_op02_qualification"}, {"drwa_soak_qualification"}} {
			context := build.Default
			context.GOOS, context.GOARCH, context.BuildTags, context.CgoEnabled = platform[0], platform[1], tags, true
			contexts = append(contexts, context)
		}
	}
	return contexts
}

type sp279SourceFile struct {
	path string
	raw  []byte
}

// sp279ProductionDirs reads the non-test Go files of the census roots,
// grouped by directory, with the overlay replacing or adding files.
func sp279ProductionDirs(t *testing.T, overlay map[string][]byte) map[string][]sp279SourceFile {
	t.Helper()
	dirs := map[string][]sp279SourceFile{}
	seen := map[string]bool{}
	for _, root := range sp279CensusRoots {
		require.NoError(t, filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				// The same DEFECTS 51 tolerance as the name census walk.
				if path != root && errors.Is(walkErr, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
					return nil
				}
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			clean := filepath.Clean(path)
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if replaced, ok := overlay[clean]; ok {
				raw = replaced
			}
			seen[clean] = true
			dirs[filepath.Dir(clean)] = append(dirs[filepath.Dir(clean)], sp279SourceFile{path: clean, raw: raw})
			return nil
		}))
	}
	for path, raw := range overlay {
		if !seen[path] {
			dirs[filepath.Dir(path)] = append(dirs[filepath.Dir(path)], sp279SourceFile{path: path, raw: raw})
		}
	}
	for dir := range dirs {
		sort.Slice(dirs[dir], func(i, j int) bool { return dirs[dir][i].path < dirs[dir][j].path })
	}
	return dirs
}

// sp279Importer resolves this package to its source-checked types and every
// other import to an empty package. In-package types therefore resolve
// fully; an external value cannot carry a funding type (the generic check
// below keeps that true).
type sp279Importer struct {
	drwa     *types.Package
	external map[string]*types.Package
}

func (i *sp279Importer) Import(path string) (*types.Package, error) {
	if path == sp279DRWAPath && i.drwa != nil {
		return i.drwa, nil
	}
	if pkg, ok := i.external[path]; ok {
		return pkg, nil
	}
	name := path[strings.LastIndex(path, "/")+1:]
	if strings.HasPrefix(name, "v") && strings.Trim(name[1:], "0123456789") == "" && strings.Count(path, "/") > 0 {
		trimmed := strings.TrimSuffix(path, "/"+name)
		name = trimmed[strings.LastIndex(trimmed, "/")+1:]
	}
	pkg := types.NewPackage(path, strings.NewReplacer("-", "_", ".", "_").Replace(name))
	pkg.MarkComplete()
	i.external[path] = pkg
	return pkg, nil
}

// sp279HasFundingType reports whether typ is built from a funding type.
func sp279HasFundingType(typ types.Type, funding map[*types.TypeName]bool, depth int) bool {
	if typ == nil || depth > 8 {
		return false
	}
	switch value := typ.(type) {
	case *types.Named:
		if funding[value.Obj()] {
			return true
		}
		if arguments := value.TypeArgs(); arguments != nil {
			for index := 0; index < arguments.Len(); index++ {
				if sp279HasFundingType(arguments.At(index), funding, depth+1) {
					return true
				}
			}
		}
	case *types.Alias:
		return sp279HasFundingType(types.Unalias(value), funding, depth+1)
	case *types.Pointer:
		return sp279HasFundingType(value.Elem(), funding, depth+1)
	case *types.Slice:
		return sp279HasFundingType(value.Elem(), funding, depth+1)
	case *types.Array:
		return sp279HasFundingType(value.Elem(), funding, depth+1)
	case *types.Map:
		return sp279HasFundingType(value.Key(), funding, depth+1) || sp279HasFundingType(value.Elem(), funding, depth+1)
	case *types.Chan:
		return sp279HasFundingType(value.Elem(), funding, depth+1)
	case *types.Tuple:
		for index := 0; index < value.Len(); index++ {
			if sp279HasFundingType(value.At(index).Type(), funding, depth+1) {
				return true
			}
		}
	}
	return false
}

type sp279TypedCensus struct {
	users map[string]bool
	// sites names, per user, each funding-typed expression: line, text, type.
	sites map[string]map[string]bool
	// externalGenerics lists instantiations of another package's generic
	// type or function with a funding type argument; their results would be
	// invisible to this census, so there must be none.
	externalGenerics []string
	// unselected lists production files no build context selected.
	unselected   []string
	fundingTypes []string
}

func sp279CheckPackage(fset *token.FileSet, files []*ast.File, importer types.Importer, path string) (*types.Package, *types.Info) {
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
		Uses: map[*ast.Ident]types.Object{}, Instances: map[*ast.Ident]types.Instance{}}
	config := types.Config{Importer: importer, Error: func(error) {}, FakeImportC: true}
	pkg, _ := config.Check(path, fset, files, info)
	return pkg, info
}

// sp279TypedFundingUsers runs the typed census over the census roots.
func sp279TypedFundingUsers(t *testing.T, overlay map[string][]byte) sp279TypedCensus {
	t.Helper()
	dirs := sp279ProductionDirs(t, overlay)
	census := sp279TypedCensus{users: map[string]bool{}, sites: map[string]map[string]bool{}}
	selected := map[string]bool{}
	fundingTypes := map[string]bool{}
	for _, context := range sp279BuildContexts() {
		fset := token.NewFileSet()
		parsed := map[string][]*ast.File{}
		paths := map[*ast.File]string{}
		for dir, sources := range dirs {
			for _, source := range sources {
				match, err := context.MatchFile(filepath.Dir(source.path), filepath.Base(source.path))
				if overlay[source.path] != nil {
					match, err = true, nil
				}
				require.NoError(t, err, source.path)
				if !match {
					continue
				}
				file, err := parser.ParseFile(fset, source.path, source.raw, parser.SkipObjectResolution)
				require.NoError(t, err, source.path)
				selected[source.path] = true
				parsed[dir] = append(parsed[dir], file)
				paths[file] = source.path
			}
		}
		importer := &sp279Importer{external: map[string]*types.Package{}}
		drwa, drwaInfo := sp279CheckPackage(fset, parsed["."], importer, sp279DRWAPath)
		require.NotNil(t, drwa)
		funding := map[*types.TypeName]bool{}
		for _, name := range drwa.Scope().Names() {
			if object, ok := drwa.Scope().Lookup(name).(*types.TypeName); ok && sp279FundingNames.MatchString(name) {
				funding[object] = true
				fundingTypes[name] = true
			}
		}
		require.NotEmpty(t, funding)
		importer.drwa = drwa
		infos := map[string]*types.Info{".": drwaInfo}
		for dir, files := range parsed {
			if dir == "." {
				continue
			}
			imports := false
			for _, file := range files {
				for _, spec := range file.Imports {
					imports = imports || strings.Trim(spec.Path.Value, "`\"") == sp279DRWAPath
				}
			}
			if !imports {
				continue
			}
			// Each directory is one package; a mixed main/test layout is not
			// present in the production files of these roots.
			_, infos[dir] = sp279CheckPackage(fset, files, importer, "census/"+dir)
		}
		mark := func(position token.Pos) {
			census.users[filepath.Clean(fset.Position(position).Filename)] = true
		}
		for dir, info := range infos {
			for expression, value := range info.Types {
				if sp279HasFundingType(value.Type, funding, 0) {
					mark(expression.Pos())
					position := fset.Position(expression.Pos())
					file := filepath.Clean(position.Filename)
					if census.sites[file] == nil {
						census.sites[file] = map[string]bool{}
					}
					census.sites[file][fmt.Sprintf("%d: %s : %s", position.Line, types.ExprString(expression),
						types.TypeString(value.Type, types.RelativeTo(drwa)))] = true
				}
			}
			for identifier, object := range info.Uses {
				if object != nil && sp279HasFundingType(object.Type(), funding, 0) {
					mark(identifier.Pos())
				}
			}
			for identifier, object := range info.Defs {
				if object != nil && sp279HasFundingType(object.Type(), funding, 0) {
					mark(identifier.Pos())
				}
			}
			for _, file := range parsed[dir] {
				ast.Inspect(file, func(node ast.Node) bool {
					var target ast.Expr
					var indices []ast.Expr
					switch value := node.(type) {
					case *ast.IndexExpr:
						target, indices = value.X, []ast.Expr{value.Index}
					case *ast.IndexListExpr:
						target, indices = value.X, value.Indices
					default:
						return true
					}
					selector, ok := target.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					qualifier, ok := selector.X.(*ast.Ident)
					if !ok {
						return true
					}
					imported, ok := info.Uses[qualifier].(*types.PkgName)
					if !ok || imported.Imported().Path() == sp279DRWAPath {
						return true
					}
					for _, index := range indices {
						if sp279IndexHasFundingType(index, info, file, drwa, dir == ".", funding) {
							census.externalGenerics = append(census.externalGenerics, fset.Position(index.Pos()).String())
						}
					}
					return true
				})
			}
		}
	}
	for _, sources := range dirs {
		for _, source := range sources {
			if !selected[source.path] {
				census.unselected = append(census.unselected, source.path)
			}
		}
	}
	for name := range fundingTypes {
		census.fundingTypes = append(census.fundingTypes, name)
	}
	sort.Strings(census.fundingTypes)
	sort.Strings(census.externalGenerics)
	unique := census.externalGenerics[:0]
	for index, site := range census.externalGenerics {
		if index == 0 || census.externalGenerics[index-1] != site {
			unique = append(unique, site)
		}
	}
	census.externalGenerics = unique
	sort.Strings(census.unselected)
	return census
}

// The sentinel for F5: a production file that reaches the funding owner only
// through a field, without spelling any name the name census matches, is a
// funding user of the typed census; one that spells nothing of the owner and
// holds no funding-typed value is not.
func TestQualSP279TypedCensusFindsAFieldOnlyFundingUser(t *testing.T) {
	hostile := []byte("package drwa\n\nfunc sp279HostileFieldUse(r *emergencyReplication) bool {\n\treturn r.funding != nil\n}\n")
	require.False(t, sp279FundingNames.Match(hostile), "the sentinel must not spell an owner name")
	census := sp279TypedFundingUsers(t, map[string][]byte{"sp279_hostile_sentinel.go": hostile})
	require.True(t, census.users["sp279_hostile_sentinel.go"])

	benign := []byte("package drwa\n\nfunc sp279BenignFieldUse(r *emergencyReplication) bool {\n\treturn r.owner != nil\n}\n")
	census = sp279TypedFundingUsers(t, map[string][]byte{"sp279_benign_sentinel.go": benign})
	require.False(t, census.users["sp279_benign_sentinel.go"])

	// A value returned by an owner method is a use as well, as is an
	// alias of a funding type and an instantiation of another package's
	// generic with one.
	returned := []byte("package drwa\n\nfunc sp279HostileReturn(r *emergencyReplication) bool {\n\tstate, _ := r.funding.Read(\"x\", nil)\n\treturn state != nil\n}\n")
	census = sp279TypedFundingUsers(t, map[string][]byte{"sp279_return_sentinel.go": returned})
	require.True(t, census.users["sp279_return_sentinel.go"])
	generic := []byte("package drwa\n\nimport \"sync/atomic\"\n\ntype sp279Hidden = CarrierFunding\n\nvar sp279HiddenOwner atomic.Pointer[sp279Hidden]\n")
	census = sp279TypedFundingUsers(t, map[string][]byte{"sp279_generic_sentinel.go": generic})
	require.True(t, census.users["sp279_generic_sentinel.go"])
	require.Len(t, census.externalGenerics, 1)
	require.Contains(t, census.externalGenerics[0], "sp279_generic_sentinel.go")

	// The factory side is checked with the same types: a factory file that
	// holds the owner through a drwa field is a user.
	factory := []byte("package processing\n\nimport \"github.com/multiversx/mx-chain-go/process/drwa\"\n\nfunc sp279FactoryField(args drwa.ArgsSetupOrigin) bool {\n\treturn args.Funding != nil\n}\n")
	path := filepath.Clean("../../factory/processing/sp279_factory_sentinel.go")
	require.False(t, sp279FundingNames.Match(factory))
	census = sp279TypedFundingUsers(t, map[string][]byte{path: factory})
	require.True(t, census.users[path])
}

// sp279IndexHasFundingType reports whether a type argument names a funding
// type. An instantiation of an unresolved (empty) imported generic is not
// type-checked, so its argument identifiers are also resolved by scope.
func sp279IndexHasFundingType(index ast.Expr, info *types.Info, file *ast.File, drwa *types.Package, inDRWA bool, funding map[*types.TypeName]bool) bool {
	if value, typed := info.Types[index]; typed && value.IsType() && sp279HasFundingType(value.Type, funding, 0) {
		return true
	}
	found := false
	ast.Inspect(index, func(node ast.Node) bool {
		var object types.Object
		switch value := node.(type) {
		case *ast.SelectorExpr:
			qualifier, ok := value.X.(*ast.Ident)
			if !ok {
				return true
			}
			for _, spec := range file.Imports {
				path := strings.Trim(spec.Path.Value, "`\"")
				name := path[strings.LastIndex(path, "/")+1:]
				if spec.Name != nil {
					name = spec.Name.Name
				}
				if path == sp279DRWAPath && name == qualifier.Name {
					object = drwa.Scope().Lookup(value.Sel.Name)
				}
			}
		case *ast.Ident:
			object = info.Uses[value]
			if object == nil && inDRWA {
				object = drwa.Scope().Lookup(value.Name)
			}
		}
		if typeName, ok := object.(*types.TypeName); ok && sp279HasFundingType(typeName.Type(), funding, 0) {
			found = true
		}
		return !found
	})
	return found
}
