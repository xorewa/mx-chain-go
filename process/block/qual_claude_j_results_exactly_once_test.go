package block

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Lane J, D-4 premise of the extending INITIAL checkpoint: along one V3
// chain accepted by VerifyHeaderExecutionResults, every execution result is
// carried by exactly one header (executionResultsVerifier.go:77-82
// consecutive results; :121-155 the last-result info; :163-178 the first
// result follows the previous header's last result). The generator proposes
// random windows, including overlapping (duplicate), gapped and reordered
// ones; only headers the real verifier accepts extend the chain. A verifier
// that admitted a duplicate would fail the exactly-once assertion.
func TestQualClaudeJV3ChainCarriesEveryResultExactlyOnce(t *testing.T) {
	for seed := int64(1); seed <= 40; seed++ {
		t.Run(fmt.Sprint("seed-", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			result := func(n uint64) *block.ExecutionResult {
				return &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
					HeaderHash: []byte(fmt.Sprintf("header-%d", n)), HeaderNonce: n, HeaderRound: n + 1,
					RootHash: []byte(fmt.Sprintf("root-%d", n))}}
			}
			genesisInfo := &block.ExecutionResultInfo{NotarizedInRound: 0, ExecutionResult: &block.BaseExecutionResult{HeaderNonce: 0}}
			prev := &block.HeaderV3{Nonce: 0, Round: 0, LastExecutionResult: genesisInfo}
			var pending []data.BaseExecutionResultHandler
			chain := &testscommon.ChainHandlerStub{
				GetCurrentBlockHeaderCalled:     func() data.HeaderHandler { return prev },
				GetCurrentBlockHeaderHashCalled: func() []byte { return []byte("prev") },
			}
			manager := &processMocks.ExecutionManagerMock{
				GetPendingExecutionResultsCalled: func() ([]data.BaseExecutionResultHandler, error) { return pending, nil },
			}
			verifier, err := NewExecutionResultsVerifier(chain, manager)
			require.NoError(t, err)

			carriedBy := make(map[uint64]int)
			accepted, rejected, duplicatesTried := 0, 0, 0
			for nonce := uint64(1); nonce <= 300; nonce++ {
				last := prev.LastExecutionResult.ExecutionResult.HeaderNonce
				for attempt := 0; ; attempt++ {
					// A random window [start, start+count) of executed blocks
					// (< nonce): start may overlap the carried prefix, skip a
					// gap, or be reordered.
					start := uint64(1)
					if last > 2 {
						start = last - 2 + uint64(rng.Intn(5))
					} else {
						start = 1 + uint64(rng.Intn(3))
					}
					count := rng.Intn(4)
					if attempt > 20 {
						start, count = last+1, 0 // always acceptable: carry nothing
					}
					var results []data.BaseExecutionResultHandler
					for k := 0; k < count && start+uint64(k) < nonce; k++ {
						results = append(results, result(start+uint64(k)))
					}
					if len(results) > 1 && rng.Intn(6) == 0 {
						results[0], results[1] = results[1], results[0]
					}
					header := &block.HeaderV3{Nonce: nonce, Round: nonce + 1}
					header.LastExecutionResult = prev.LastExecutionResult
					if len(results) != 0 {
						if results[0].GetHeaderNonce() <= last {
							duplicatesTried++
						}
						lastResult := results[len(results)-1].(*block.ExecutionResult)
						header.LastExecutionResult = &block.ExecutionResultInfo{NotarizedInRound: header.Round,
							ExecutionResult: lastResult.BaseExecutionResult}
						casted := make([]*block.ExecutionResult, 0, len(results))
						for _, r := range results {
							casted = append(casted, r.(*block.ExecutionResult))
						}
						header.ExecutionResults = casted
					}
					pending = results
					if verifier.VerifyHeaderExecutionResults(header) != nil {
						rejected++
						continue
					}
					accepted++
					for _, r := range results {
						carriedBy[r.GetHeaderNonce()]++
					}
					prev = header
					break
				}
			}
			for n, times := range carriedBy {
				require.Equal(t, 1, times, "result of block %d carried %d times", n, times)
			}
			last := prev.LastExecutionResult.ExecutionResult.HeaderNonce
			for n := uint64(1); n <= last; n++ {
				require.Equal(t, 1, carriedBy[n], "result of block %d carried exactly once (no gap)", n)
			}
			require.Positive(t, duplicatesTried, "the generator offered duplicate windows")
			require.Positive(t, rejected)
			require.Positive(t, accepted)
		})
	}
}
