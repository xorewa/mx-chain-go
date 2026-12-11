package processing

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

// The entry-276 exception is restricted to an independently reviewed exact
// source candidate, not to names that a future implementation can avoid.
// Include every production Go source (including newly added, untracked files),
// module/workspace locks and native build inputs. A change to any such input
// needs a new independent mechanism census before replacing this seal.
// This is a qualification test, not proof of runtime executable identity.
const initialProfileSourceCensus = "16dd11292ae640b77442ee1ec97813dc91a264e13a2d72df12523880e9f375d8"

func initialProfileSourceInput(name string) bool {
	base := path.Base(name)
	switch base {
	case "go.mod", "go.sum", "go.work", "go.work.sum":
		return true
	}
	switch path.Ext(name) {
	case ".go":
		return !strings.HasSuffix(name, "_test.go")
	case ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".s", ".S", ".syso", ".a", ".so", ".dll", ".dylib", ".rs", ".proto", ".wasm", ".wat":
		return true
	case ".toml", ".json", ".yaml", ".yml":
		return strings.HasPrefix(name, "cmd/node/config/")
	default:
		return false
	}
}

func hashInitialProfileSources(source fs.FS) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(source, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("INITIAL source census: symbolic link %s", name)
		}
		if !initialProfileSourceInput(name) {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("INITIAL source census: non-regular source %s", name)
		}
		raw, err := fs.ReadFile(source, name)
		if err != nil {
			return err
		}
		// WalkDir order is lexical. A NUL-terminated relative path and
		// fixed-length content digest uniquely frame each source.
		_, _ = fmt.Fprintf(h, "%s\x00", name)
		digest := sha256.Sum256(raw)
		_, _ = h.Write(digest[:])
		return nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func verifyInitialProfileSourceCensus(source fs.FS, expected string) error {
	actual, err := hashInitialProfileSources(source)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("INITIAL mechanism census changed: got %s; independent requalification required", actual)
	}
	return nil
}

func TestQualSP258InitialProfileExactCandidateCensus(t *testing.T) {
	require.NoError(t, verifyInitialProfileSourceCensus(os.DirFS("../.."), initialProfileSourceCensus))
}

func TestQualSP258InitialProfileSourceCensusRefusals(t *testing.T) {
	// Inert test-only source specimens; no release mechanism is implemented.
	baseline := fstest.MapFS{
		"go.mod":                            {Data: []byte("module specimen\n")},
		"vm/governance.go":                  {Data: []byte("package vm\n")},
		"process/drwa/networkPlaneCodec.go": {Data: []byte("package drwa\n")},
		"factory/processing/profile.go":     {Data: []byte("package processing\n")},
	}
	expected, err := hashInitialProfileSources(baseline)
	require.NoError(t, err)
	require.NoError(t, verifyInitialProfileSourceCensus(baseline, expected))
	for _, tc := range []struct {
		name string
		file string
		data string
	}{
		{"governance", "vm/governance.go", "package vm\ntype releaseTarget struct{}\n"},
		{"convergence", "process/drwa/convergence.go", "package drwa\ntype releaseFamily struct{}\n"},
		{"codec-or-ACK", "process/drwa/networkPlaneCodec.go", "package drwa\ntype releaseACKOwner struct{}\n"},
		{"runtime-plane", "process/drwa/planeOwner.go", "package drwa\ntype runtimePlane struct{}\n"},
		{"alternate-supplier", "factory/processing/profile.go", "package processing\ntype anotherProfileSupplier struct{}\n"},
		{"arbitrary-new-source-name", "newpackage/owner.go", "package newpackage\ntype Unknown struct{}\n"},
		{"dependency", "go.mod", "module other\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := make(fstest.MapFS)
			for name, file := range baseline {
				changed[name] = file
			}
			changed[tc.file] = &fstest.MapFile{Data: []byte(tc.data)}
			require.ErrorContains(t, verifyInitialProfileSourceCensus(changed, expected), "independent requalification required")
		})
	}
	baseline["linked-source"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("outside")}
	require.ErrorContains(t, verifyInitialProfileSourceCensus(baseline, expected), "symbolic link")
	delete(baseline, "linked-source")
	delete(baseline, "vm/governance.go")
	require.ErrorContains(t, verifyInitialProfileSourceCensus(baseline, expected), "independent requalification required")
}
