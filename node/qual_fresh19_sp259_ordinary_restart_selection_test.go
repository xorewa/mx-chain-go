package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Exercise ordinary configuration selection through the component-cycle
// boundary only. No provider, listener, protected deployment or node is run.
func TestQualFresh19SP259OrdinaryRestartKeepsSelectedInputs(t *testing.T) {
	for _, exported := range []bool{false, true} {
		t.Run(map[bool]string{false: "configured", true: "native-export"}[exported], func(t *testing.T) {
			dir := t.TempDir()
			configured := filepath.Join(dir, "ordinary.json")
			importDir := filepath.Join(dir, "ordinary-export")
			exportedNodes := filepath.Join(importDir, common.NodesSetupJsonFileName)
			retained := filepath.Join(dir, "retained.db")
			require.NoError(t, os.MkdirAll(importDir, 0700))
			require.NoError(t, os.WriteFile(configured, []byte("configured"), 0600))
			require.NoError(t, os.WriteFile(exportedNodes, []byte("exported"), 0600))
			require.NoError(t, os.WriteFile(retained, []byte("ordinary-retained"), 0600))
			cfg := &config.Configs{
				GeneralConfig:            &config.Config{},
				FlagsConfig:              &config.ContextFlagsConfig{WorkingDir: dir, DbDir: dir},
				ConfigurationPathsHolder: &config.ConfigurationPathsHolder{Nodes: configured},
			}
			cfg.GeneralConfig.Hardfork.AfterHardFork = exported
			cfg.GeneralConfig.Hardfork.ImportFolder = "ordinary-export"
			runner, err := NewNodeRunner(cfg)
			require.NoError(t, err)
			want := configured
			if exported {
				want = exportedNodes
			}
			for i := 0; i < 3; i++ {
				require.NoError(t, runner.prepareDRWAComponentCycle())
				selected, err := runner.getNodesFileName()
				require.NoError(t, err)
				require.Equal(t, want, selected)
				stop, err := runner.finishComponentCreationCycle(nextOperationShouldRestart)
				require.NoError(t, err)
				require.False(t, stop)
				require.Same(t, cfg, runner.configs)
				require.Nil(t, runner.configs.DRWAInitialProgrammeStartup)
				require.Nil(t, runner.drwaContinuation)
				for path, contents := range map[string]string{
					configured: "configured", exportedNodes: "exported", retained: "ordinary-retained",
				} {
					raw, err := os.ReadFile(path)
					require.NoError(t, err)
					require.Equal(t, []byte(contents), raw)
				}
			}
			stop, err := runner.finishComponentCreationCycle(nextOperationShouldStop)
			require.NoError(t, err)
			require.True(t, stop)
			require.NoDirExists(t, filepath.Join(dir, common.DefaultDBPath))
		})
	}
}
