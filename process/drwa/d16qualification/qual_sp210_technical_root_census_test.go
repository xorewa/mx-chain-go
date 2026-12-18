package d16qualification

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// d16GitGrep runs a census from the repository root. git grep exits 1 when
// nothing matches; that is returned as empty output, not as an error.
func d16GitGrep(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", append([]string{"grep"}, args...)...)
	cmd.Dir = "../../.."
	out, err := cmd.Output()
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 && len(out) == 0 {
		return nil
	}
	require.NoError(t, err)
	return out
}

// d16CensusFiles returns the files named in "file:text" git grep output.
func d16CensusFiles(out []byte) map[string]bool {
	files := map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if file, _, ok := strings.Cut(line, ":"); ok {
			files[file] = true
		}
	}
	return files
}

const (
	d16WriterCodeCommand    = "git grep -E 'SaveKeyValue\\(' -- 'process/drwa/root*.go' ':!*_test.go'"
	d16InstallationPrefix   = "git grep -E '"
	d16InstallationPathspec = "' -- '*.go' ':!*_test.go'"
)

func d16WriterCodeOutput(t *testing.T) []byte {
	return d16GitGrep(t, "-E", `SaveKeyValue\(`, "--", "process/drwa/root*.go", ":!*_test.go")
}

func d16InstallationOutput(t *testing.T) []byte {
	return d16GitGrep(t, "-E", technicalRootInstallationPattern, "--", "*.go", ":!*_test.go")
}

// Re-execute both retained technical-root censuses on the selected source
// tree rather than comparing two copies of a digest. Writer code presence and
// writer installation are separate results (owner decision 324). A changed
// output must be reviewed under SP2-10/SP2-56 and, for installation, forces
// the owner decision 268 D16 re-run; passing is not a runtime observation.
func TestQualSP210TechnicalRootWriterCensus(t *testing.T) {
	require.Equal(t, d16WriterCodeCommand, technicalRootWriterCode.Command)
	require.Equal(t, "writer code present", technicalRootWriterCode.Result)
	require.Equal(t, "SP2-56", technicalRootWriterCode.DueRow)
	code := d16WriterCodeOutput(t)
	require.NotEmpty(t, code, "technical-root writer code census is empty: the writer was removed or renamed; review under SP2-56")
	require.Equal(t, technicalRootWriterCode.OutputSHA256, fmt.Sprintf("%x", sha256.Sum256(code)),
		"technical-root writer code census changed: requalification under SP2-10/SP2-56 required")

	require.Equal(t, d16InstallationPrefix+technicalRootInstallationPattern+d16InstallationPathspec,
		technicalRootWriterInstallation.Command)
	require.Equal(t, "writer not installed; not reachable from a production path", technicalRootWriterInstallation.Result)
	require.Equal(t, "SP2-56", technicalRootWriterInstallation.DueRow)
	installation := d16InstallationOutput(t)
	require.Empty(t, d16TechnicalRootInstallations(installation),
		"technical-root writer installed: owner decisions 268/324 require the D16 re-run on this candidate")
	require.Equal(t, technicalRootWriterInstallation.OutputSHA256, fmt.Sprintf("%x", sha256.Sum256(installation)),
		"technical-root writer installation census changed: owner decisions 268/324 require the D16 re-run on this "+
			"candidate and requalification of this census under SP2-10/SP2-56")
	// Every writer the name-independent sweep finds must be a method of an
	// owner the installation census names, so no writer is installed unseen.
	for _, writer := range d16RootRecordWriters(t) {
		_, function, _ := strings.Cut(writer, " ")
		receiver, _, _ := strings.Cut(function, ".")
		require.True(t, d16RootOwnerTypes[receiver], "technical-root record writer outside the installation census: %s", writer)
	}

	// SP2-56 added the read-only native reader in f133f87c2a, its
	// host binding in 0cc5253769, and selection checks in 9248b7ae64.
	// These exact readers are not writers. Any added, removed or changed
	// implementation requires requalification.
	const readers = "process/drwa/requalificationNativeHost.go:74:func (h *nativeRequalificationHost) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {\n" +
		"process/drwa/rootNativeFenceReader.go:289:func (r *nativeRootFenceReader) ReadVerifiedRootEffectivity(token []byte, epoch uint64, cebHash []byte) (RootEffectivitySnapshot, error) {\n"
	out := d16GitGrep(t, "-n", "-E", `func .*ReadVerifiedRootEffectivity\(`, "--", "*.go", ":!*_test.go", ":!process/drwa/d16qualification/*")
	require.Equal(t, readers, string(out), "typed reader census changed: requalification required")

	// Bind the complete, unnormalized method declarations, including every
	// body byte, to the reviewed source commits, not just the grep matches.
	for _, reader := range []struct {
		file, receiver, sourceCommit, digest string
	}{
		{
			file: "requalificationNativeHost.go", receiver: "nativeRequalificationHost",
			sourceCommit: "0cc52537695bbf01c4d40edc8b3375868198882e",
			digest:       "b5aa6a38c67b939e4afc57ec29c1ce48e75f078b774dfd5d87880eae7f9b424d",
		},
		{
			file: "rootNativeFenceReader.go", receiver: "nativeRootFenceReader",
			sourceCommit: "9248b7ae648dbbf752c04360bd3d910aa6c99e6e",
			digest:       "24320accb4a19936d845f0e77f234505a2d976c32221dca2b6b6d35232267442",
		},
	} {
		raw, err := os.ReadFile("../" + reader.file)
		require.NoError(t, err)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, reader.file, raw, 0)
		require.NoError(t, err)
		matches := 0
		for _, declaration := range file.Decls {
			method, ok := declaration.(*ast.FuncDecl)
			if !ok || method.Name.Name != "ReadVerifiedRootEffectivity" {
				continue
			}
			require.NotNil(t, method.Body)
			require.NotNil(t, method.Recv)
			require.Len(t, method.Recv.List, 1)
			pointer, ok := method.Recv.List[0].Type.(*ast.StarExpr)
			require.True(t, ok)
			receiver, ok := pointer.X.(*ast.Ident)
			require.True(t, ok)
			require.Equal(t, reader.receiver, receiver.Name)
			span := raw[fset.PositionFor(method.Pos(), false).Offset:fset.PositionFor(method.End(), false).Offset]
			require.Equal(t, reader.digest, fmt.Sprintf("%x", sha256.Sum256(span)),
				"typed reader implementation changed: %s (%s); requalification required", reader.file, reader.sourceCommit)
			matches++
		}
		require.Equal(t, 1, matches, reader.file)
	}
}

func d16ReceiverName(method *ast.FuncDecl) string {
	if method.Recv == nil || len(method.Recv.List) != 1 {
		return ""
	}
	expr := method.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

// The record types a technical-root effectivity writer must handle: the
// selected record and its physical keys, the built record set, the progress
// and version it persists, and the phase receipt. They are the reader's
// inputs, so a writer of effectivity cannot avoid them by renaming itself.
var d16RootRecordAnchors = map[string]bool{
	"RootSelectedRecord": true, "RootNativeKeys": true, "rootNativeBuilt": true,
	"RootTransitionProgress": true, "RootAuthorityVersion": true, "RootPhaseReceipt": true,
}

var d16PersistenceCalls = map[string]bool{"SaveKeyValue": true, "SetStorage": true, "SetStorageForAddress": true, "Put": true}

// d16RootRecordWriters finds, without relying on writer names, every
// production function that both persists (account data, system storage or
// storer) and handles technical-root record types. It returns "file func".
func d16RootRecordWriters(t *testing.T) []string {
	t.Helper()
	list := d16GitGrep(t, "-l", "-E", `SaveKeyValue\(|SetStorage(ForAddress)?\(|\.Put\(`, "--", "*.go", ":!*_test.go",
		":!process/drwa/d16qualification/*", ":!vendor/*")
	var writers []string
	for _, file := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		if file == "" {
			continue
		}
		raw, err := os.ReadFile("../../../" + file)
		require.NoError(t, err)
		parsed, err := parser.ParseFile(token.NewFileSet(), file, raw, 0)
		require.NoError(t, err, file)
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			if d16PersistsRootRecords(function) {
				writers = append(writers, file+" "+d16ReceiverName(function)+"."+function.Name.Name)
			}
		}
	}
	sort.Strings(writers)
	return writers
}

func d16PersistsRootRecords(function *ast.FuncDecl) bool {
	persists, anchored := false, false
	ast.Inspect(function, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if selector, ok := n.Fun.(*ast.SelectorExpr); ok && d16PersistenceCalls[selector.Sel.Name] {
				persists = true
			}
		case *ast.Ident:
			anchored = anchored || d16RootRecordAnchors[n.Name]
		case *ast.SelectorExpr:
			anchored = anchored || d16RootRecordAnchors[n.Sel.Name]
		}
		return true
	})
	if !anchored && function.Recv != nil {
		// A method persisting through a receiver that is itself a root
		// writer owner is a writer even if this method names no record type.
		anchored = d16RootOwnerTypes[d16ReceiverName(function)]
	}
	return persists && anchored
}

// d16RootOwnerTypes is filled from the installation pattern so that both
// censuses use the same SP2-56 owner set.
var d16RootOwnerTypes = func() map[string]bool {
	owners := map[string]bool{}
	group := regexp.MustCompile(`NewRoot\(([A-Za-z|]+)\)`).FindStringSubmatch(technicalRootInstallationPattern)
	for _, name := range strings.Split(group[1], "|") {
		owners["Root"+name] = true
	}
	return owners
}()

// Owner decision 324: writer code presence is reported from a name-independent
// sweep. Every production function that persists technical-root records must
// sit in a file of the writer code census, so the census cannot report
// "no writer" or miss a writer named outside its pattern (entry 316).
func TestQualSP210TechnicalRootWriterCodeSweep(t *testing.T) {
	writers := d16RootRecordWriters(t)
	require.NotEmpty(t, writers, "no technical-root record writer found; the writer code census result must be reviewed")
	require.Equal(t, technicalRootWriterCodePresent, technicalRootWriterCode.Result)
	censused := d16CensusFiles(d16WriterCodeOutput(t))
	for _, writer := range writers {
		file, _, _ := strings.Cut(writer, " ")
		require.True(t, censused[file], "technical-root record writer outside the writer code census: %s", writer)
	}
	t.Logf("technical-root record writers:\n%s", strings.Join(writers, "\n"))
}

// d16TechnicalRootInstallations returns each installation census line that
// installs or constructs a writer outside the SP2-56 owners' own files: a
// production call of an attach method (the only setter of the factory's root
// owner fields), or a constructor call or literal outside process/drwa/root*.go.
// The SP2-56 installation census test classifies the full shape set; this is
// the D16 re-run trigger and does not replace it.
func d16TechnicalRootInstallations(out []byte) []string {
	attach := regexp.MustCompile(`AttachDRWARoot[A-Za-z]*\(`)
	construct := regexp.MustCompile(`NewRoot[A-Za-z]+\(|&Root[A-Za-z]+\{`)
	var installed []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		file, text, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		text = strings.TrimSpace(text)
		declaration := strings.HasPrefix(text, "func ")
		rootFile := path.Dir(file) == "process/drwa" && strings.HasPrefix(path.Base(file), "root")
		switch {
		case attach.MatchString(text) && !declaration:
			installed = append(installed, line)
		case construct.MatchString(text) && !rootFile:
			installed = append(installed, line)
		}
	}
	return installed
}

// The trigger must fire on the first installation shapes and accept the
// current declarations and compositions.
func TestQualSP210TechnicalRootInstallationTrigger(t *testing.T) {
	require.Empty(t, d16TechnicalRootInstallations(d16InstallationOutput(t)))
	for _, line := range []string{
		"factory/processing/processComponents.go:	if err = pcf.AttachDRWARootGasPhase(owner); err != nil {",
		"cmd/node/main.go:	err = factory.AttachDRWARootReplicaCarrier(carrier)",
		"factory/processing/drwaFinalityImport.go:	writer, err := drwa.NewRootNativeWriter(drwa.ArgsRootNativeWriter{Accounts: accounts})",
		"process/drwa/setupShard.go:	return &RootNativeWriter{codec: codec}, nil",
	} {
		require.Equal(t, []string{line}, d16TechnicalRootInstallations([]byte(line+"\n")), line)
	}
	for _, line := range []string{
		"factory/processing/drwaRootStartFunding.go:func (pcf *processComponentsFactory) AttachDRWARootGasPhase(owner *drwa.RootGasPhaseOwner) error {",
		"process/drwa/rootNativeReplicaWriter.go:	base, err := NewRootNativeWriter(ArgsRootNativeWriter{Accounts: args.Accounts, Marshaller: args.Marshaller,",
		"process/drwa/rootNativeWriter.go:	return &RootNativeWriter{codec: codec, mapping: mapping, boundary: args.Boundary, source: args.Source}, nil",
	} {
		require.Empty(t, d16TechnicalRootInstallations([]byte(line+"\n")), line)
	}
	// A census change is visible as a digest change even when the
	// classifier above accepts the new line.
	changed := append(bytes.Clone(d16InstallationOutput(t)), []byte("process/drwa/rootNativeWriter.go:	return &RootNativeWriter{}, nil\n")...)
	require.NotEqual(t, technicalRootWriterInstallation.OutputSHA256, fmt.Sprintf("%x", sha256.Sum256(changed)))
}
