package drwaBuilders

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// This package is test support: no product file of the module — no Go file
// that is not a test file — imports it, and it imports nothing of the
// module's product packages itself.
func TestNoProductCodeImportsTheseBuilders(t *testing.T) {
	const self = "github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)
	checked, importers := 0, 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// DEFECTS 51: an entry that vanishes during the walk - another package's
			// test creates and deletes its own directories while packages run in
			// parallel - is skipped; only a not-exist error, only for a path other
			// than the root, only for an entry that is not a Go file. Every other
			// walk error stays fatal.
			if path != root && errors.Is(walkErr, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return walkErr
		}
		if entry.IsDir() {
			if name := entry.Name(); path != root && (strings.HasPrefix(name, ".") || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		checked++
		own := filepath.Dir(path) == filepath.Join(root, "testscommon", "drwaBuilders")
		for _, spec := range file.Imports {
			imported := strings.Trim(spec.Path.Value, `"`)
			if imported == self {
				importers++
				require.True(t, strings.HasSuffix(path, "_test.go"), "%s imports the test-support builders and is not a test file", path)
			}
			if own {
				require.False(t, strings.HasPrefix(imported, "github.com/multiversx/mx-chain-go/"), "%s imports %s", path, imported)
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Greater(t, checked, 1000, "the module's files were read")
	require.NotZero(t, importers, "the builders are used by at least one test")
}
