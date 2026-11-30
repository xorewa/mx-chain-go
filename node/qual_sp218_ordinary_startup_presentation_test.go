package node

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

type qualSP218RatingsDisplay struct {
	proposerIncrease, proposerDecrease, validatorIncrease, validatorDecrease int32
}

func (d qualSP218RatingsDisplay) ProposerIncreaseRatingStep() int32       { return d.proposerIncrease }
func (d qualSP218RatingsDisplay) ProposerDecreaseRatingStep() int32       { return d.proposerDecrease }
func (d qualSP218RatingsDisplay) ValidatorIncreaseRatingStep() int32      { return d.validatorIncrease }
func (d qualSP218RatingsDisplay) ValidatorDecreaseRatingStep() int32      { return d.validatorDecrease }
func (d qualSP218RatingsDisplay) ConsecutiveMissedBlocksPenalty() float32 { return 1 }

func TestQualSP218OrdinaryStartupRatingsDisplay(t *testing.T) {
	t.Parallel()
	ratings := &testscommon.RatingsInfoMock{
		MetaRatingsStepDataProperty:  qualSP218RatingsDisplay{2, -3, 4, -5},
		ShardRatingsStepDataProperty: qualSP218RatingsDisplay{6, -7, 8, -9},
	}
	require.Equal(t, "meta:\nProposerIncrease=2\nProposerDecrease=-3\nValidatorIncrease=4\nValidatorDecrease=-5\n\nshard:\nProposerIncrease=6\nProposerDecrease=-7\nValidatorIncrease=8\nValidatorDecrease=-9", createStringFromRatingsData(ratings))
}

func TestQualSP218OrdinaryNodeSetupFileSelection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configured := filepath.Join(dir, "nodes.json")
	cfg := &config.Configs{
		GeneralConfig:            &config.Config{},
		FlagsConfig:              &config.ContextFlagsConfig{WorkingDir: dir},
		ConfigurationPathsHolder: &config.ConfigurationPathsHolder{Nodes: configured},
	}
	runner := &nodeRunner{configs: cfg}
	got, err := runner.getNodesFileName()
	require.NoError(t, err)
	require.Equal(t, configured, got)
	cfg.GeneralConfig.Hardfork.AfterHardFork = true
	cfg.GeneralConfig.Hardfork.ImportFolder = "export"
	got, err = runner.getNodesFileName()
	require.EqualError(t, err, "cannot find "+common.NodesSetupJsonFileName+" in the export folder")
	require.Empty(t, got)
	export := filepath.Join(dir, "export")
	require.NoError(t, os.Mkdir(export, 0700))
	path := filepath.Join(export, common.NodesSetupJsonFileName)
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0600))
	got, err = runner.getNodesFileName()
	require.NoError(t, err)
	require.Equal(t, path, got)
}
