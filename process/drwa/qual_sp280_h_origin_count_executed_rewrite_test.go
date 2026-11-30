package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The origin count of nativeOriginSCRReferences (nativeOriginCarriers.go,
// `if origins != 1`) under the decode-rewrite sweep of the EXECUTED header.
//
// The read decodes the carrying header twice: readBoundedContext's object,
// in which the function counts the results of the caller's origin; and the
// account read's own decode, which takes its root from the one result naming
// the hash of the executed header's bytes AS THEY ARE at that decode. The
// executed header's bytes are hashed by the context read and again by the
// account read, with decode calls between. A rewrite of the executed header
// E_a (the origin) into another executed header E_b of the same length -
// one byte of its chain identifier changed, a field the account read does
// not compare - makes the account read look for hash(E_b).
//
// Two carrying headers, each sealed and authenticated through the fixture's
// meta chain:
//   - one result naming E_b and NONE naming the origin;
//   - one result naming E_b and TWO naming the origin.
//
// Without a rewrite the read is refused (the account read finds no result,
// or two, for the origin). With the rewrite at any decode call, the read
// must still be refused: the origin count is then the only refusal left.
func TestQualSP280OriginCountUnderTheExecutedHeaderRewrite(t *testing.T) {
	for label, results := range map[string]func(named, origin *block.ExecutionResult) []*block.ExecutionResult{
		"E_b named once, the origin not at all": func(named, _ *block.ExecutionResult) []*block.ExecutionResult {
			return []*block.ExecutionResult{named}
		},
		"E_b named once, the origin twice": func(named, origin *block.ExecutionResult) []*block.ExecutionResult {
			return []*block.ExecutionResult{named, origin, origin}
		},
	} {
		qualSweepDecodeRewrites(t, "origin count, "+label, true,
			func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
				f, _ := newQualOriginReferencesFixture(t)
				executedA := bytes.Clone(f.w.Account.ExecutedHeader)
				s := &block.HeaderV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(s, executedA))
				require.NotEmpty(t, s.ChainID)
				s.ChainID = bytes.Clone(s.ChainID)
				s.ChainID[len(s.ChainID)-1] ^= 1
				executedB := f.encode(t, s)
				require.Len(t, executedB, len(executedA), "a same-length executed header")
				require.NotEqual(t, f.hash(executedA), f.hash(executedB))

				require.Len(t, f.h.ExecutionResults, 1)
				origin := f.h.ExecutionResults[0]
				require.Equal(t, f.hash(executedA), origin.BaseExecutionResult.HeaderHash)
				copyOf := func(r *block.ExecutionResult) *block.ExecutionResult {
					c := *r
					base := *r.BaseExecutionResult
					c.BaseExecutionResult = &base
					return &c
				}
				named := copyOf(origin)
				named.BaseExecutionResult.HeaderHash = f.hash(executedB)
				f.h.ExecutionResults = results(named, copyOf(origin))
				f.reseal(t)

				f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
				f.r.codec.marshaller = wrap(f.r.codec.marshaller)
				return qualDecodeRewriteWorld{
					Read: func() (interface{}, error) {
						value, refs, readErr := readQualOriginReferences(f, f.limit-f.budget)
						return []interface{}{value, refs}, readErr
					},
					Rewrites: []qualDecodeRewrite{{Name: "the executed header into another of the same length", From: executedA, To: executedB}},
				}
			})
	}
}
