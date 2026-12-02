// Report exact statement counts, following the function/block overlap rule
// used by go tool cover -func. Package totals include every compiler block,
// including package-level initializers. No attribution or threshold gate.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/tools/cover"
)

type counts struct {
	Covered int64 `json:"covered"`
	Total   int64 `json:"total"`
}

func (c *counts) add(other counts) {
	c.Covered += other.Covered
	c.Total += other.Total
}

func (c *counts) block(b cover.ProfileBlock) {
	c.Total += int64(b.NumStmt)
	if b.Count > 0 {
		c.Covered += int64(b.NumStmt)
	}
}

type function struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Name string `json:"name"`
	counts
}

type fileCounts struct {
	File string `json:"file"`
	counts
}

type result struct {
	Package string `json:"package"`
	counts
	Below90 []function   `json:"below_90"`
	Files   []fileCounts `json:"files"`
}

func before(line, col int, p token.Position) bool {
	return line < p.Line || (line == p.Line && col < p.Column)
}

func functions(source, filename string, blocks []cover.ProfileBlock) ([]function, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, source, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	out := []function{}
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		start, end := fset.Position(fd.Pos()), fset.Position(fd.End())
		f := function{File: filename, Line: start.Line, Name: fd.Name.Name}
		for _, b := range blocks {
			// Identical half-open overlap to go tool cover -func.
			if !before(b.StartLine, b.StartCol, end) ||
				!before(start.Line, start.Column, token.Position{Line: b.EndLine, Column: b.EndCol}) {
				continue
			}
			f.block(b)
		}
		// Compare integer counts, never the rounded display percentage.
		if f.Total > 0 && 10*f.Covered < 9*f.Total {
			out = append(out, f)
		}
	}
	return out, nil
}

func measure(profilePaths []string, root, module string, packages []string) ([]result, error) {
	out := make([]result, len(packages))
	index := make(map[string]int)
	for i, pkg := range packages {
		if pkg != module && !strings.HasPrefix(pkg, module+"/") {
			return nil, fmt.Errorf("package outside module: %s", pkg)
		}
		if _, exists := index[pkg]; exists {
			return nil, fmt.Errorf("duplicate package: %s", pkg)
		}
		index[pkg] = i
		out[i] = result{Package: pkg, Below90: []function{}, Files: []fileCounts{}}
	}
	seen := make(map[string]bool)
	for _, profilePath := range profilePaths {
		profiles, err := cover.ParseProfiles(profilePath)
		if err != nil {
			return nil, err
		}
		for _, p := range profiles {
			i, wanted := index[path.Dir(p.FileName)]
			if !wanted {
				continue
			}
			if seen[p.FileName] {
				return nil, fmt.Errorf("roster file appears in multiple profiles: %s", p.FileName)
			}
			seen[p.FileName] = true
			relative := strings.TrimPrefix(p.FileName, module+"/")
			if path.Clean(relative) != relative || path.IsAbs(relative) || strings.HasPrefix(relative, "../") {
				return nil, fmt.Errorf("invalid profile filename: %s", p.FileName)
			}
			file := fileCounts{File: relative}
			for _, b := range p.Blocks {
				if b.NumStmt < 0 || b.Count < 0 || b.StartLine < 1 || b.StartCol < 1 ||
					before(b.EndLine, b.EndCol, token.Position{Line: b.StartLine, Column: b.StartCol}) {
					return nil, fmt.Errorf("invalid block: %s", p.FileName)
				}
				file.block(b)
			}
			out[i].add(file.counts)
			out[i].Files = append(out[i].Files, file)
			f, err := functions(filepath.Join(root, filepath.FromSlash(relative)), relative, p.Blocks)
			if err != nil {
				return nil, err
			}
			out[i].Below90 = append(out[i].Below90, f...)
		}
	}
	for _, pkg := range out {
		if pkg.Total == 0 {
			return nil, fmt.Errorf("no statement profile for %s", pkg.Package)
		}
	}
	return out, nil
}

func main() {
	root := flag.String("root", "", "module source root")
	module := flag.String("module", "", "module import path")
	profiles := flag.String("profiles", "", "comma-separated coverage profile paths")
	flag.Parse()
	if *root == "" || *module == "" || *profiles == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "root, module, profiles and exact package paths required")
		os.Exit(1)
	}
	result, err := measure(strings.Split(*profiles, ","), *root, *module, flag.Args())
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
