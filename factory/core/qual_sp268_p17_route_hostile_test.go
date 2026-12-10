package core

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/smartContract/builtInFunctions"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-68, carry T10/HOSTILE (FA-01 close, "route-hostile fixture cases not
// executed; group5 not_checked"): the route checker of
// qual_drwa_p17_routes_test.go is run against hostile fixtures and hostile
// sources. Every case starts from a real fixture node or the real source and
// changes exactly one thing; the checker must refuse each one. The healthy
// fixture passing is TestQualDRWAP17RouteSources.

func qualSP268RouteNode(t *testing.T, root, file, receiver, function string) qualP17RouteNode {
	t.Helper()
	for _, node := range qualP17Routes(t).Nodes {
		if node.Root == root && node.File == file && node.Receiver == receiver && node.Function == function {
			return node
		}
	}
	t.Fatalf("fixture node %s/%s/%s.%s missing", root, file, receiver, function)
	return qualP17RouteNode{}
}

func qualSP268Hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// qualSP268Rebind recomputes the node's file and body hashes over a mutated
// source, so that only the property under test can differ.
func qualSP268Rebind(node qualP17RouteNode, raw []byte) qualP17RouteNode {
	node.Hash = qualSP268Hash(raw)
	lines := strings.SplitAfter(string(raw), "\n")
	node.BodyHash = qualSP268Hash([]byte(strings.Join(lines[node.Start-1:node.End], "")))
	return node
}

func TestQualSP268RouteCheckerRejectsHostileFixtures(t *testing.T) {
	for _, subject := range []struct{ root, file, receiver, function string }{
		{"node", "vm/systemSmartContracts/esdt.go", "*esdt", "execute"},
		{"node", "process/smartContract/hooks/blockChainHook.go", "*BlockChainHookImpl", "ProcessBuiltInFunction"},
		{"node", "vm/systemSmartContracts/drwaPublicCall.go", "*vmContext", "executeWithDRWAErrorCheck"},
		{"builtin", "builtInFunctions/esdtTransferGate.go", "", "executeWithESDTTransferGate"},
	} {
		healthy := qualSP268RouteNode(t, subject.root, subject.file, subject.receiver, subject.function)
		require.NoError(t, qualP17CheckRouteSource(healthy), "the healthy node passes")
		require.NotEmpty(t, healthy.Calls)
		name := subject.root + "/" + subject.receiver + "." + subject.function
		hostile := map[string]struct {
			mutate func(qualP17RouteNode) qualP17RouteNode
			reason string
		}{
			"source_hash": {func(n qualP17RouteNode) qualP17RouteNode { n.Hash = strings.Repeat("0", 64); return n }, "source changed"},
			"start_moved": {func(n qualP17RouteNode) qualP17RouteNode { n.Start++; return n }, "function moved"},
			"end_moved":   {func(n qualP17RouteNode) qualP17RouteNode { n.End--; return n }, "function moved"},
			"body_hash":   {func(n qualP17RouteNode) qualP17RouteNode { n.BodyHash = strings.Repeat("1", 64); return n }, "function body differs"},
			"call_removed": {func(n qualP17RouteNode) qualP17RouteNode {
				n.Calls = append([]qualP17Call(nil), n.Calls[1:]...)
				return n
			}, "source call inventory differs"},
			"call_added": {func(n qualP17RouteNode) qualP17RouteNode {
				n.Calls = append(append([]qualP17Call(nil), n.Calls...), qualP17Call{n.Calls[0].Line, "p17Unclassified"})
				return n
			}, "source call inventory differs"},
			"call_line": {func(n qualP17RouteNode) qualP17RouteNode {
				n.Calls = append([]qualP17Call(nil), n.Calls...)
				n.Calls[0].Line++
				return n
			}, "source call inventory differs"},
			"call_renamed": {func(n qualP17RouteNode) qualP17RouteNode {
				n.Calls = append([]qualP17Call(nil), n.Calls...)
				n.Calls[0].Expression += "__P17_UNCLASSIFIED"
				return n
			}, "source call inventory differs"},
			"function_missing": {func(n qualP17RouteNode) qualP17RouteNode { n.Function += "__P17_UNCLASSIFIED"; return n }, "function missing"},
			"receiver_swapped": {func(n qualP17RouteNode) qualP17RouteNode { n.Receiver = "*p17Unclassified"; return n }, "function missing"},
			"unknown_root":     {func(n qualP17RouteNode) qualP17RouteNode { n.Root = "evidence"; return n }, "unknown route root"},
			"absolute_path": {func(n qualP17RouteNode) qualP17RouteNode {
				n.File = filepath.Join(string(filepath.Separator), "tmp", n.File)
				return n
			}, "absolute route source"},
			"parent_path":  {func(n qualP17RouteNode) qualP17RouteNode { n.File = "../" + n.File; return n }, "route source leaves its root"},
			"missing_file": {func(n qualP17RouteNode) qualP17RouteNode { n.File += ".p17"; return n }, "no such file"},
		}
		for fault, tc := range hostile {
			t.Run(name+"/"+fault, func(t *testing.T) {
				require.ErrorContains(t, qualP17CheckRouteSource(tc.mutate(healthy)), tc.reason)
			})
		}
	}
}

// A hostile SOURCE with a hostile fixture rebound to it: the file and body
// hashes and the lines all match, and only the call inventory differs. The
// checker refuses it on the call inventory alone.
func TestQualSP268RouteCheckerRejectsAnInsertedCall(t *testing.T) {
	node := qualSP268RouteNode(t, "node", "process/smartContract/hooks/blockChainHook.go", "*BlockChainHookImpl", "ProcessBuiltInFunction")
	raw, err := os.ReadFile(filepath.Join("..", "..", node.File))
	require.NoError(t, err)
	lines := strings.SplitAfter(string(raw), "\n")
	header := lines[node.Start-1]
	require.True(t, strings.HasSuffix(header, "{\n"), header)
	// Same line count: the inserted call is on the declaration line.
	lines[node.Start-1] = strings.TrimSuffix(header, "\n") + " _ = p17Unclassified(input);\n"
	mutated := []byte(strings.Join(lines, ""))
	rebound := qualSP268Rebind(node, mutated)
	require.ErrorContains(t, qualP17CheckRouteNode(mutated, rebound), "source call inventory differs")

	// Control: the same rebinding over the unchanged source passes.
	require.NoError(t, qualP17CheckRouteNode(raw, qualSP268Rebind(node, raw)))
}

// The dispatch-target checker refuses a label redirected to another handler
// and a label that calls two handlers.
func TestQualSP268DispatchTargetsRejectHostileSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vm", "systemSmartContracts", "esdt.go"))
	require.NoError(t, err)
	healthy, err := qualP17DispatchTargets(raw)
	require.NoError(t, err)
	require.Equal(t, "issue", healthy[`"issue"`])

	source := string(raw)
	const issueCase = "case \"issue\":\n\t\treturn e.issue(args)\n"
	require.Equal(t, 1, strings.Count(source, issueCase))

	redirected, err := qualP17DispatchTargets([]byte(strings.Replace(source, issueCase, "case \"issue\":\n\t\treturn e.mint(args)\n", 1)))
	require.NoError(t, err)
	require.Equal(t, "mint", redirected[`"issue"`])
	require.NotEqual(t, healthy, redirected, "a redirected handler is a different dispatch")

	_, err = qualP17DispatchTargets([]byte(strings.Replace(source, issueCase, "case \"issue\":\n\t\te.mint(args)\n\t\treturn e.issue(args)\n", 1)))
	require.ErrorContains(t, err, "unexpected multi-target dispatch")
}

type qualSP268UnclassifiedBuiltin struct{ vmcommon.BuiltinFunction }

// The implementation-type check is an equality of type sets: a container
// carrying one more, unreviewed implementation is not the reviewed set.
func TestQualSP268RouteImplementationsRejectAnUnreviewedType(t *testing.T) {
	expected := make(map[string]bool)
	for _, impl := range qualP17Routes(t).Implementations {
		expected[impl.Type] = true
	}
	args, _, _, _ := qualDRWACandidateBuiltInArgs(t, 0)
	factory, err := builtInFunctions.CreateBuiltInFunctionsFactory(args)
	require.NoError(t, err)
	container := factory.BuiltInFunctionContainer()
	transfer, err := container.Get(nativeCore.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	types := func() map[string]bool {
		actual := make(map[string]bool)
		for key := range container.Keys() {
			function, getErr := container.Get(key)
			require.NoError(t, getErr)
			actual[reflect.TypeOf(function).String()] = true
		}
		return actual
	}
	require.Equal(t, expected, types())
	require.NoError(t, container.Add("P17UnclassifiedTestEndpoint", &qualSP268UnclassifiedBuiltin{transfer}))
	require.NotEqual(t, expected, types())
}
