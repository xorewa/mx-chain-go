package node

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// Without a selected original native binding, the post-startup observer may
// neither read chain tuples nor emit a qualification result.
func TestQualSP210PostStartupUnconfiguredDoesNotEmit(t *testing.T) {
	runner := &nodeRunner{configs: &config.Configs{FlagsConfig: &config.ContextFlagsConfig{WorkingDir: t.TempDir()}}}
	chain := &ordinaryD16FinalTuple{}
	emissions := 0
	runner.observeD16PostStartup(func(d16qualification.Observation) { emissions++ }, time.UnixMilli(1720000000000), chain, nil)
	require.Zero(t, emissions)
	require.Zero(t, chain.calls)
	require.Zero(t, chain.executedCalls)
}
