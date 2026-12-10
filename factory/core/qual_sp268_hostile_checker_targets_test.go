package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-68, T10/HOSTILE group 5: the hostile dispatch and implementation cases
// of qual_sp268_p17_route_hostile_test.go compare the parsed hostile value
// with the healthy one; they do not run the check that refuses it. These
// cases run the same checks TestQualDRWAP17RouteDispatchTargets and
// TestQualDRWAP17RouteImplementations run, with the reviewed fixture as the
// expectation, so that a weakened check fails here.

func qualSP268ReviewedDispatchTargets(t *testing.T) map[string]string {
	t.Helper()
	expected := make(map[string]string)
	for _, row := range qualP17Routes(t).SystemRoutes {
		expected[row.Expression] = row.Handler
	}
	require.NotEmpty(t, expected)
	return expected
}

func TestQualSP268DispatchCheckRefusesHostileSource(t *testing.T) {
	expected := qualSP268ReviewedDispatchTargets(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "vm", "systemSmartContracts", "esdt.go"))
	require.NoError(t, err)
	require.NoError(t, qualP17CheckDispatchTargets(expected, raw), "the reviewed source passes")

	source := string(raw)
	const issueCase = "case \"issue\":\n\t\treturn e.issue(args)\n"
	require.Equal(t, 1, strings.Count(source, issueCase))
	hostile := map[string]string{
		"redirected":    strings.Replace(source, issueCase, "case \"issue\":\n\t\treturn e.mint(args)\n", 1),
		"multi_target":  strings.Replace(source, issueCase, "case \"issue\":\n\t\te.mint(args)\n\t\treturn e.issue(args)\n", 1),
		"label_added":   strings.Replace(source, issueCase, issueCase+"\tcase \"p17Unclassified\":\n\t\treturn e.mint(args)\n", 1),
		"label_removed": strings.Replace(source, issueCase, "", 1),
	}
	for name, mutated := range hostile {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, source, mutated)
			require.Error(t, qualP17CheckDispatchTargets(expected, []byte(mutated)))
		})
	}
}

func TestQualSP268ImplementationCheckRefusesUnreviewedType(t *testing.T) {
	expected := make(map[string]bool)
	for _, impl := range qualP17Routes(t).Implementations {
		expected[impl.Type] = true
	}
	require.NotEmpty(t, expected)
	args, _, _, _ := qualDRWACandidateBuiltInArgs(t, 0)
	factory, err := builtInFunctions.CreateBuiltInFunctionsFactory(args)
	require.NoError(t, err)
	container := factory.BuiltInFunctionContainer()
	require.NoError(t, qualP17CheckImplementationTypes(expected, container), "the reviewed container passes")

	transfer, err := container.Get(nativeCore.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	require.NoError(t, container.Add("P17UnclassifiedTestEndpoint", &qualSP268UnclassifiedBuiltin{transfer}))
	require.Error(t, qualP17CheckImplementationTypes(expected, container), "one more, unreviewed implementation type")

	// A reviewed type missing from the expectation is refused as well.
	fewer := make(map[string]bool)
	for key := range expected {
		fewer[key] = true
	}
	for key := range fewer {
		delete(fewer, key)
		break
	}
	container.Remove("P17UnclassifiedTestEndpoint")
	require.Error(t, qualP17CheckImplementationTypes(fewer, container), "an implementation type outside the reviewed set")
	require.NoError(t, qualP17CheckImplementationTypes(expected, container), "control: the reviewed container again")
}
