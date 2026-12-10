package block_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// The native collector constructs the ordinary result from the existing
// block fixture. The native save owner, not a test Put, publishes its bytes.
// The component inputs are local unit-test fixtures, not canonical chain data.
func TestQualFresh19SP222OrdinaryCollectedResultWriterReadback(t *testing.T) {
	components, header, body := createSubComponentsForCollectExecutionResultsTest()
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	components["marshalizer"] = mar
	components["hasher"] = hasher
	service := dataRetriever.NewChainStorer()
	writer := testscommon.CreateMemUnit()
	service.AddStorer(dataRetriever.ExecutionResultsUnit, writer)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	components["store"] = service
	p, err := blproc.ConstructPartialShardBlockProcessorForTest(components)
	require.NoError(t, err)
	headerBytes, err := mar.Marshal(header)
	require.NoError(t, err)
	hash := hasher.Compute(string(headerBytes))
	result, err := p.CollectExecutionResults(hash, header, body)
	require.NoError(t, err)
	shardResult, ok := result.(*block.ExecutionResult)
	require.True(t, ok)
	require.Equal(t, uint64(1350), result.GetGasUsed())
	require.Equal(t, big.NewInt(1000), shardResult.AccumulatedFees)
	require.Equal(t, big.NewInt(100), shardResult.DeveloperFees)
	require.Equal(t, header.GetEpoch(), result.GetHeaderEpoch())
	require.Equal(t, header.GetNonce(), result.GetHeaderNonce())
	require.Equal(t, hash, result.GetHeaderHash())
	require.NotEmpty(t, shardResult.GetMiniBlockHeaders())
	require.NoError(t, p.SaveExecutionResult(result))
	writer.ClearCache()
	raw, err := writer.GetFromEpoch(hash, header.GetEpoch())
	require.NoError(t, err)
	read, err := process.UnmarshalShardExecutionResult(mar, raw)
	require.NoError(t, err)
	// Protobuf decodes an empty repeated bytes field to nil. Compare the
	// exact wire representation before and after decoding, not Go slice
	// allocation details.
	reencoded, err := mar.Marshal(read)
	require.NoError(t, err)
	require.Equal(t, raw, reencoded)
	expected, err := mar.Marshal(result)
	require.NoError(t, err)
	require.Equal(t, expected, raw)
}
