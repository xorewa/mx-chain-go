// Emit declaration identities and physical source coordinates, not coverage hits.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
)

type declaration struct {
	Name     string `json:"name"`
	Receiver string `json:"receiver"`
	Span     [4]int `json:"span"`
}

func declarations(root string, files []string) (map[string][]declaration, error) {
	out := make(map[string][]declaration)
	for _, name := range files {
		if !filepath.IsLocal(name) {
			return nil, fmt.Errorf("invalid relative source")
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, filepath.Join(root, name), nil, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var buf bytes.Buffer
			if fn.Recv != nil {
				if err = printer.Fprint(&buf, fset, fn.Recv.List[0].Type); err != nil {
					return nil, err
				}
			}
			start, end := fset.PositionFor(fn.Pos(), false), fset.PositionFor(fn.End(), false)
			out[name] = append(out[name], declaration{fn.Name.Name, buf.String(), [4]int{start.Line, start.Column, end.Line, end.Column}})
		}
	}
	return out, nil
}

func main() {
	var files []string
	if len(os.Args) != 2 {
		panic("expected source root")
	}
	if err := json.NewDecoder(os.Stdin).Decode(&files); err != nil {
		panic(err)
	}
	out, err := declarations(os.Args[1], files)
	if err != nil {
		panic(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
