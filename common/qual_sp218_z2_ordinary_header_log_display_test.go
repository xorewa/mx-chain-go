package common_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// Capture only the explicitly synthetic report message, with no log emission
// from the observer itself.
type ordinaryHeaderReportCapture struct {
	mu   sync.Mutex
	args [][]string
}

func (c *ordinaryHeaderReportCapture) Output(line logger.LogLineHandler) []byte {
	if line.GetLoggerName() == "common" && line.GetMessage() == "Proposed header local-display fixture" {
		c.mu.Lock()
		c.args = append(c.args, slices.Clone(line.GetArgs()))
		c.mu.Unlock()
	}
	return nil
}

func (c *ordinaryHeaderReportCapture) IsInterfaceNil() bool { return c == nil }

func (c *ordinaryHeaderReportCapture) snapshot() [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.args)
}

// Ordinary diagnostic presentation of a detached metadata DTO. No header is
// proposed, received, checked, persisted or otherwise processed by the node.
func TestQualSP218Z2OrdinaryHeaderLogDisplay(t *testing.T) {
	// Intentionally not parallel: the logger level is process-local shared state.
	commonLog := logger.GetOrCreate("common")
	previousLevel := commonLog.GetLevel()
	commonLog.SetLevel(logger.LogDebug)
	t.Cleanup(func() { commonLog.SetLevel(previousLevel) })

	capture := &ordinaryHeaderReportCapture{}
	writer := &bytes.Buffer{}
	require.NoError(t, logger.AddLogObserver(writer, capture))
	t.Cleanup(func() { require.NoError(t, logger.RemoveLogObserver(writer)) })

	header := &block.Header{Nonce: 12, Epoch: 3, TxCount: 5, TimeStamp: 1234, SoftwareVersion: []byte("demo")}
	for _, enabled := range []bool{false, true} {
		calls := 0
		config := &testscommon.CommonConfigsHandlerStub{
			PrintPrettifiedHeaderCalled: func() bool {
				calls++
				return enabled
			},
		}
		common.LogPrettifiedHeader(header, "local-display", "fixture", config)
		require.Equal(t, 1, calls)
		if !enabled {
			require.Empty(t, capture.snapshot())
		}
	}

	lines := capture.snapshot()
	require.Len(t, lines, 1)
	require.Len(t, lines[0], 2)
	require.Equal(t, "header", lines[0][0])
	var display map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(lines[0][1]), &display))
	for field, want := range map[string]string{
		"nonce": "12", "epoch": "3", "txCount": "5", "timeStamp": "1234",
		"softwareVersion": `"64656d6f"`, "accumulatedFees": "null",
	} {
		require.Equal(t, want, string(display[field]), field)
	}
}
