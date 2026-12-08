package block_test

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// Native oracle: baseline 5123176d1f, shardblockProposal.go:307–339,
// metablockProposal.go:338–370. Closed hooks must not change the ordinary
// result, notifications or header state, even for candidate-less proposals.
func TestQualRev17ClosedProposalOrdinarySweep(t *testing.T) {
	cases := append(qualClaudeG2Cases(), qualClaudeG2Case{
		name: "wrong_body_type", header: func(l string) data.HeaderHandler { return qualClaudeG2Header(l, 0) },
		body: &qualSP224NonNativeBody{&block.Body{}}, want: process.ErrWrongTypeAssertion,
		trace: []string{"busy", "round", "epoch", "idle"},
	})
	for _, locus := range []string{"shard", "meta"} {
		for _, mode := range qualClaudeG2Modes {
			for _, tc := range cases {
				// The existing equivalence suite separately covers busy and
				// account-state errors (including meta's wrapped error).
				if tc.busy || tc.fail == "journal" {
					continue
				}
				t.Run(locus+"/"+string(mode)+"/"+tc.name, func(t *testing.T) {
					h := qualClaudeG2NewHarness(t, locus, mode)
					h.traceRequestEpoch = true
					require.NoError(t, h.hook.Close())
					before := h.hookState()
					header := tc.header(locus)
					got := h.run(tc.fail, header, tc.body)
					var trace []string
					for _, event := range tc.trace {
						trace = append(trace, event)
						if event == "epoch" {
							trace = append(trace, fmt.Sprintf("request_epoch:%d", header.GetEpoch()))
						}
					}
					require.True(t, got.rawErr == tc.want, "exact error identity: expected %v, got %v", tc.want, got.rawErr)
					require.Equal(t, tc.want != nil, got.ResultNil)
					require.Equal(t, trace, got.Trace)
					require.True(t, got.IdleAfter)
					if tc.install {
						require.Equal(t, header.GetNonce(), got.HookAfter.Nonce)
						require.Equal(t, header.GetRound(), got.HookAfter.Round)
						require.Equal(t, header.GetEpoch(), got.HookAfter.Epoch)
					} else {
						require.Equal(t, before, got.HookAfter)
					}
					require.False(t, got.duringCtx)
					require.Error(t, got.afterErr)
				})
			}
		}
	}
}
