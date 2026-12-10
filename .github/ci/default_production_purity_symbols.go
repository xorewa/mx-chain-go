// Standalone CI tool: source attribution for the untagged node's actual nm
// symbols. Not part of the product build.
package main

import (
	"bufio"
	"debug/dwarf"
	"debug/elf"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type source struct {
	Path         string `json:"path"`
	ImportPath   string `json:"import_path"`
	Name         string `json:"name"`
	WholePackage bool   `json:"whole_package"`
}

type attribution struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}

type index struct {
	files         map[string]source
	decls         map[string]attribution
	types         map[string]attribution
	wholePackages map[string]bool
}

func receiverName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		name := receiverName(x.X)
		if name != "" {
			return "(*" + name + ")"
		}
	case *ast.IndexExpr:
		return receiverName(x.X)
	case *ast.IndexListExpr:
		return receiverName(x.X)
	}
	return ""
}

func newIndex(sources []source) (*index, error) {
	idx := &index{map[string]source{}, map[string]attribution{}, map[string]attribution{}, map[string]bool{}}
	for _, src := range sources {
		path, err := filepath.Abs(src.Path)
		if err != nil {
			return nil, err
		}
		idx.files[filepath.Clean(path)] = src
		if src.WholePackage {
			idx.wholePackages[src.ImportPath] = true
		}
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		pkg := src.ImportPath
		if f.Name.Name == "main" {
			pkg = "main"
		}
		add := func(name string, pos token.Pos, typeDecl bool) {
			a := attribution{src.Name, fs.PositionFor(pos, false).Line, "declaration"}
			idx.decls[pkg+"."+name] = a
			if typeDecl {
				idx.types[pkg+"."+name] = a
			}
		}
		for _, d := range f.Decls {
			switch n := d.(type) {
			case *ast.FuncDecl:
				// init numbering is compiler assigned across files, so only
				// the linked PC line can attribute an init function.
				if n.Name.Name == "init" {
					continue
				}
				name := n.Name.Name
				if n.Recv != nil {
					recv := receiverName(n.Recv.List[0].Type)
					if recv == "" {
						return nil, fmt.Errorf("unknown receiver at %s", fs.Position(n.Pos()))
					}
					name = recv + "." + name
				}
				add(name, n.Pos(), false)
				if n.Recv != nil {
					if recv := receiverName(n.Recv.List[0].Type); !strings.HasPrefix(recv, "(*") {
						add("(*"+recv+")."+n.Name.Name, n.Pos(), false)
					}
				}
			case *ast.GenDecl:
				for _, spec := range n.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						add(s.Name.Name, s.Pos(), true)
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if name.Name != "_" {
								add(name.Name, name.Pos(), false)
							}
						}
					}
				}
			}
		}
	}
	return idx, nil
}

var compilerSuffix = regexp.MustCompile(`(\.func[0-9]+|\.deferwrap[0-9]+|\.gowrap[0-9]+|\.[0-9]+|-fm|\.abi0|\.abiinternal)+$`)

var jumpTableSuffix = regexp.MustCompile(`\.jump[0-9]+$`)

func (idx *index) declaration(symbol string) (attribution, bool) {
	if a, ok := idx.decls[symbol]; ok {
		return a, true
	}
	// Go 1.26.11 cmd/compile/internal/ssa/rewrite.go:2462-2467
	// derives the jump table symbol from its owning function symbol.
	// The function is the only accessor. Attribute the exact parent,
	// including a compiler-derived closure, never a package-wide token.
	if parent := jumpTableSuffix.ReplaceAllString(symbol, ""); parent != symbol {
		if a, ok := idx.declaration(parent); ok {
			a.Kind = "compiler-derived jump table"
			return a, true
		}
		return attribution{}, false
	}
	base := compilerSuffix.ReplaceAllString(symbol, "")
	if base != symbol {
		if a, ok := idx.decls[base]; ok {
			a.Kind = "compiler-derived declaration"
			return a, true
		}
	}
	return attribution{}, false
}

// Linker-generated type helpers have no Go source PC. Attribute only a
// complete qualified declared type identity, never a shared receiver token,
// method name or arbitrary identifier. Qualified type boundaries are required.
var typeReference = regexp.MustCompile(`(?:[A-Za-z0-9_.~/-]+\.)[A-Za-z_][A-Za-z0-9_]*`)

func (idx *index) generatedType(symbol string) (attribution, bool) {
	if !strings.HasPrefix(symbol, "type:") && !strings.HasPrefix(symbol, "go:itab.") {
		return attribution{}, false
	}
	// Strip linker prefixes; the rest uses qualified Go names.
	body := strings.TrimPrefix(strings.TrimPrefix(symbol, "go:itab."), "type:")
	body = strings.TrimPrefix(strings.TrimPrefix(body, ".eq."), ".hash.")
	for _, ref := range typeReference.FindAllString(body, -1) {
		if a, ok := idx.types[ref]; ok {
			a.Kind = "generated type reference"
			return a, true
		}
	}
	return attribution{}, false
}

// Some compiler-emitted package data (e.g. type assertion caches) has no
// source line or declaration. Include it only in an entirely selected,
// explicitly qualification-named package, never in a mixed native package.
func (idx *index) packageArtifact(symbol string) (attribution, bool) {
	for path := range idx.wholePackages {
		if strings.HasPrefix(symbol, path+"..typeAssert.") {
			return attribution{path, 0, "compiler data in fully selected package"}, true
		}
	}
	return attribution{}, false
}

// DW_AT_decl_file/line identifies the subprogram definition. An address-to-
// line lookup at its entry PC can instead name an inlined callee (or be
// relocated differently in an externally linked binary); never use it as
// proof of the symbol's defining file.
func (idx *index) dwarfDefinitions(path string) (map[string]attribution, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := f.DWARF()
	if err != nil {
		return nil, err
	}
	r := data.Reader()
	result := map[string]attribution{}
	var files []*dwarf.LineFile
	var compDir string
	namedDefinitions := 0
	for {
		entry, err := r.Next()
		if err != nil {
			return nil, err
		}
		if entry == nil {
			break
		}
		if entry.Tag == dwarf.TagCompileUnit {
			files = nil
			compDir, _ = entry.Val(dwarf.AttrCompDir).(string)
			lr, err := data.LineReader(entry)
			if err != nil {
				return nil, err
			}
			if lr != nil {
				files = lr.Files()
			}
			continue
		}
		if entry.Tag != dwarf.TagSubprogram {
			continue
		}
		name, _ := entry.Val(dwarf.AttrName).(string)
		fileIndex, fileOK := entry.Val(dwarf.AttrDeclFile).(int64)
		line, lineOK := entry.Val(dwarf.AttrDeclLine).(int64)
		if name == "" || !fileOK || !lineOK || line <= 0 || fileIndex < 0 || fileIndex >= int64(len(files)) || files[fileIndex] == nil {
			continue
		}
		namedDefinitions++
		filename := files[fileIndex].Name
		if !filepath.IsAbs(filename) {
			filename = filepath.Join(compDir, filename)
		}
		if src, ok := idx.files[filepath.Clean(filename)]; ok {
			result[name] = attribution{src.Name, int(line), "DWARF subprogram declaration"}
		}
	}
	if namedDefinitions == 0 {
		return nil, fmt.Errorf("no named DWARF subprogram definitions")
	}
	return result, nil
}

func run(binary, manifest, nmPath string) error {
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return err
	}
	var sources []source
	if err = json.Unmarshal(raw, &sources); err != nil {
		return err
	}
	idx, err := newIndex(sources)
	if err != nil {
		return err
	}
	definitions, err := idx.dwarfDefinitions(binary)
	if err != nil {
		return err
	}
	file, err := os.Open(nmPath)
	if err != nil {
		return err
	}
	defer file.Close()
	result := map[string]attribution{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		addrText, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		kind, symbol, ok := strings.Cut(strings.TrimSpace(rest), " ")
		if !ok {
			continue
		}
		_, err := strconv.ParseUint(addrText, 16, 64)
		if err != nil {
			continue
		}
		symbol = strings.TrimSpace(symbol)
		if a, ok := idx.declaration(symbol); ok {
			result[symbol] = a
			continue
		}
		if a, ok := idx.generatedType(symbol); ok {
			result[symbol] = a
			continue
		}
		if a, ok := idx.packageArtifact(symbol); ok {
			result[symbol] = a
			continue
		}
		if kind == "T" || kind == "t" {
			if a, ok := definitions[symbol]; ok {
				result[symbol] = a
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: source-attribution <node> <source-manifest> <nm>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
