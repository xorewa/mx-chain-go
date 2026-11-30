package node

import (
	"bytes"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

type qualSP218EpochDisplayCapture struct {
	mu   sync.Mutex
	rows map[string][][]string
}

func (c *qualSP218EpochDisplayCapture) IsInterfaceNil() bool { return c == nil }
func (c *qualSP218EpochDisplayCapture) Output(line logger.LogLineHandler) []byte {
	if line.GetLoggerName() != "node" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.rows[line.GetMessage()]; ok {
		c.rows[line.GetMessage()] = append(c.rows[line.GetMessage()], append([]string(nil), line.GetArgs()...))
	}
	return nil
}

func TestQualSP218OrdinaryEpochDisplay(t *testing.T) {
	// The logger is shared package state; the fixture stays nonparallel.
	previous := log.GetLevel()
	log.SetLevel(logger.LogDebug)
	t.Cleanup(func() { log.SetLevel(previous) })
	expected := map[string]string{
		"read enable epoch for esdt":                               "11",
		"read enable epoch for esdt and NFT multi transfer":        "12",
		"read enable epoch for meta ESDT, financial SFT":           "13",
		"read enable epoch for optimize nft metadata store":        "14",
		"read enable epoch for esdt NFT create on multiple shards": "15",
	}
	capture := &qualSP218EpochDisplayCapture{rows: make(map[string][][]string)}
	for label := range expected {
		capture.rows[label] = nil
	}
	writer := &bytes.Buffer{}
	require.NoError(t, logger.AddLogObserver(writer, capture))
	t.Cleanup(func() { require.NoError(t, logger.RemoveLogObserver(writer)) })
	cfg := &config.Configs{EpochConfig: &config.EpochConfig{EnableEpochs: config.EnableEpochs{
		ESDTEnableEpoch: 11, ESDTMultiTransferEnableEpoch: 12, MetaESDTSetEnableEpoch: 13,
		OptimizeNFTStoreEnableEpoch: 14, ESDTNFTCreateOnMultiShardEnableEpoch: 15,
	}}}
	printEnableEpochs(cfg)
	capture.mu.Lock()
	defer capture.mu.Unlock()
	for label, value := range expected {
		require.Equal(t, [][]string{{"epoch", value}}, capture.rows[label], label)
	}
}
