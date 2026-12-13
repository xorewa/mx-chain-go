package processor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationOrdinaryTrieChunkCloseRetainsRepeatedClosePanic(t *testing.T) {
	chunks, err := NewTrieNodeChunksProcessor(createMockTrieNodesChunksProcessorArgs())
	require.NoError(t, err)
	require.NoError(t, chunks.Close())
	chunks.WaitForStop()
	require.Panics(t, func() { _ = chunks.Close() })
}

func TestDRWAOriginalGenerationTrieChunkStartupStopAllowsOwnerClose(t *testing.T) {
	chunks, err := NewTrieNodeChunksProcessor(createMockTrieNodesChunksProcessorArgs())
	require.NoError(t, err)
	chunks.Stop()
	chunks.Stop()
	chunks.WaitForStop()
	require.NoError(t, chunks.Close())
}
