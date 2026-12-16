package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

type x64R50WrongLastMetaResult struct{ data.MetaHeaderHandler }

func (x *x64R50WrongLastMetaResult) GetLastExecutionResultHandler() data.LastExecutionResultHandler {
	return &block.ExecutionResultInfo{}
}

func TestQualX64R50MetaStateRefusesMalformedExecutedRoots(t *testing.T) {
	prevHash := []byte("previous")
	for _, tc := range []struct {
		name     string
		current  data.MetaHeaderHandler
		previous data.MetaHeaderHandler
	}{
		{name: "wrong current result type", current: &x64R50WrongLastMetaResult{MetaHeaderHandler: &block.MetaBlockV3{Nonce: 9}}},
		{name: "malformed epoch predecessor", current: &block.MetaBlock{Nonce: 9, PrevHash: prevHash,
			EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{}}}}, previous: &x64R50WrongLastMetaResult{MetaHeaderHandler: &block.MetaBlockV3{Nonce: 8}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := &finalitySignalCalls{}
			headers := map[string]data.MetaHeaderHandler{}
			if tc.previous != nil {
				headers[string(prevHash)] = tc.previous
			}
			mp := buildFinalitySignalProcessor(t, calls, 0, nil, headers)
			mp.(interface {
				UpdateState(data.MetaHeaderHandler, []byte)
			}).UpdateState(tc.current, []byte("current"))
			require.Zero(t, calls.finalNonce, "an invalid executed root cannot publish final block info")
		})
	}
}

func TestQualX64R50MetaSettledInfoRefusesMissingOrMalformedFinalHeader(t *testing.T) {
	headers, hashes := metaChain(1, 9)
	committed, committedHash := headers[string(hashes[9])], hashes[9]
	for _, tc := range []struct {
		name    string
		settled data.MetaHeaderHandler
	}{
		{name: "missing settled header"},
		{name: "wrong settled result type", settled: &x64R50WrongLastMetaResult{MetaHeaderHandler: &block.MetaBlockV3{Nonce: 8}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyHeaders := make(map[string]data.MetaHeaderHandler, len(headers))
			for key, value := range headers {
				copyHeaders[key] = value
			}
			if tc.settled == nil {
				delete(copyHeaders, string(hashes[8]))
			} else {
				copyHeaders[string(hashes[8])] = tc.settled
			}
			calls := &finalitySignalCalls{}
			mp := buildFinalitySignalProcessor(t, calls, 8, hashes[8], copyHeaders)
			mp.SetLastSignaledFinalNonce(7)
			require.False(t, mp.SignalNewlyFinalBlocks(committed, committedHash))
			require.Zero(t, calls.finalNonce, "a missing final witness cannot publish block info")
		})
	}
}
