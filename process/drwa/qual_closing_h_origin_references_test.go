package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// The reader of an origin's result carriers answers for exactly one execution
// result of that origin in the producer's header. A header that carries the
// origin twice gives no carrier list, and an origin identifier that cannot be
// a record key is refused before anything is read.
func TestQualClosingOriginReferencesNeedExactlyOneResultOfTheOrigin(t *testing.T) {
	f, expected := newQualOriginReferencesFixture(t)
	value, refs, err := readQualOriginReferences(f, f.limit-f.budget)
	require.NoError(t, err)
	require.Equal(t, f.expected, value)
	requireQualReferenceList(t, expected, refs)

	// An identifier longer than a record key holds, under a byte limit that
	// would admit it.
	long := bytes.Repeat([]byte{7}, f.r.codec.maxBytes+1)
	value, refs, err = f.r.nativeOriginSCRReferences(f.reader, f.bHash, f.consumer, f.producer, long, f.w, len(long)+1)
	require.Error(t, err)
	require.Nil(t, value)
	require.Nil(t, refs)

	// The same origin in a second execution result of the producer's header.
	first := f.h.ExecutionResults[0]
	second := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: bytes.Clone(first.BaseExecutionResult.HeaderHash), HeaderNonce: first.BaseExecutionResult.HeaderNonce,
		HeaderRound: first.BaseExecutionResult.HeaderRound, HeaderEpoch: first.BaseExecutionResult.HeaderEpoch,
		RootHash: bytes.Clone(first.BaseExecutionResult.RootHash)}}
	f.h.ExecutionResults = append(f.h.ExecutionResults, second)
	f.reseal(t)
	value, refs, err = readQualOriginReferences(f, f.limit-f.budget)
	require.Error(t, err, "two results of one origin")
	require.Nil(t, value)
	require.Nil(t, refs)
}
