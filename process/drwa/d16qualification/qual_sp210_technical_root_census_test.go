package d16qualification

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// Re-execute the retained source census on the selected source tree rather
// than comparing two copies of a digest. A changed census must be reviewed
// under SP2-56; passing this test is not a runtime observation.
func TestQualSP210TechnicalRootWriterCensus(t *testing.T) {
	const pattern = "current_root_authority|RootAuthorityEffectivityFence|ReadVerifiedRootEffectivity|ROOT_FENCE_ACK|ROOT_TARGET_READY_ACK|ROOT_CURRENT_ACK|ROOT_FENCE_CLEAR_ACK"
	const command = "git grep -n -E '" + pattern + "' -- '*.go' ':!*_test.go' ':!process/drwa/d16qualification/*'"
	require.Equal(t, command, technicalRootWriterCensus.Command)
	require.Equal(t, "no writer", technicalRootWriterCensus.Result)
	require.Equal(t, "SP2-56", technicalRootWriterCensus.DueRow)
	grep := func(pattern string) ([]byte, error) {
		cmd := exec.Command("git", "grep", "-n", "-E", pattern, "--", "*.go", ":!*_test.go", ":!process/drwa/d16qualification/*")
		cmd.Dir = "../../.."
		return cmd.Output()
	}
	out, err := grep(pattern)
	require.NoError(t, err)
	require.NotEmpty(t, out)
	require.Equal(t, technicalRootWriterCensus.OutputSHA256, fmt.Sprintf("%x", sha256.Sum256(out)), "source census changed: requalification required")
	// SP2-56 added the read-only native reader in f133f87c2a, its
	// host binding in 0cc5253769, and selection checks in 9248b7ae64.
	// These exact definitions do not establish a technical-root writer.
	// Any added, removed or changed implementation requires requalification.
	const readers = "process/drwa/requalificationNativeHost.go:74:func (h *nativeRequalificationHost) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {\n" +
		"process/drwa/rootNativeFenceReader.go:231:func (r *nativeRootFenceReader) ReadVerifiedRootEffectivity(token []byte, epoch uint64, cebHash []byte) (RootEffectivitySnapshot, error) {\n"
	out, err = grep(`func .*ReadVerifiedRootEffectivity\(`)
	require.NoError(t, err)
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
