package process

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// SP2-59 genesis-epoch restart design: ordinary (non-DRWA) nodes keep the
// upstream rule that a start in the genesis epoch reruns the genesis process
// and a later start builds empty genesis headers. The design must not change
// it; this test fails if the rule or its upstream source changes.
func TestQualSP259OrdinaryGenesisEpochRuleUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     ArgsGenesisBlockCreator
		genesis  bool
		hardfork bool
	}{
		{"start in the genesis epoch", ArgsGenesisBlockCreator{GenesisEpoch: 0, StartEpochNum: 0}, true, false},
		{"start in a later epoch", ArgsGenesisBlockCreator{GenesisEpoch: 0, StartEpochNum: 1}, false, false},
		{"configured genesis epoch, same start", ArgsGenesisBlockCreator{GenesisEpoch: 5, StartEpochNum: 5}, true, false},
		{"configured genesis epoch, later start", ArgsGenesisBlockCreator{GenesisEpoch: 5, StartEpochNum: 6}, false, false},
		{"after hardfork at its start epoch", ArgsGenesisBlockCreator{GenesisEpoch: 0, StartEpochNum: 7,
			HardForkConfig: config.HardforkConfig{AfterHardFork: true, StartEpoch: 7}}, true, true},
		{"after hardfork, later start", ArgsGenesisBlockCreator{GenesisEpoch: 0, StartEpochNum: 8,
			HardForkConfig: config.HardforkConfig{AfterHardFork: true, StartEpoch: 7}}, false, false},
	} {
		require.Equal(t, tc.genesis, mustDoGenesisProcess(tc.args), tc.name)
		require.Equal(t, tc.hardfork, mustDoHardForkImportProcess(tc.args), tc.name)
	}

	// Digests of the complete declarations in upstream v2.1.9
	// (5123176d1fa9237e52df2680d4e8bbcdc3ceb11a), recorded on 18 Dec 2026.
	upstream := map[string]string{
		"mustDoGenesisProcess":        "7ac12828ca280e9425ae5727bbe83dce73ad838ed5631a2c13f499741baab32a",
		"mustDoHardForkImportProcess": "8d1520fed50053f6a189312d181bb7de61b126387c79af24fa9ffcc2b7f61c1f",
		"CreateGenesisBlocks":         "f3eaa3da4d0813d807c26d813effa93da1c9d0c379abcd4c749bbdacd2450503",
		"createEmptyGenesisBlocks":    "9b5443e8cd99e30d9372a3317aec8c058b59406c1b5ab3f70d80c7a8305d830b",
	}
	raw, err := os.ReadFile("genesisBlockCreator.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "genesisBlockCreator.go", raw, 0)
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		expected, pinned := upstream[function.Name.Name]
		if !pinned {
			continue
		}
		span := raw[fset.PositionFor(function.Pos(), false).Offset:fset.PositionFor(function.End(), false).Offset]
		require.Equal(t, expected, fmt.Sprintf("%x", sha256.Sum256(span)), "%s differs from upstream", function.Name.Name)
		seen[function.Name.Name] = true
	}
	require.Len(t, seen, len(upstream))
}
