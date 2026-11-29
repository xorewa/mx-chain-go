package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
)

// qualSP222LateVerifier is the reader's own header-integrity verifier until
// its call number `at`; on that call it either fails or changes the decoded
// header before answering as the real one does. It stands for a dependency
// that does not answer as the product's does. carrying records the number of
// the call that verified the header carrying the origin's execution result.
type qualSP222LateVerifier struct {
	process.HeaderIntegrityVerifier
	calls    int
	at       int
	fail     error
	change   func(*block.HeaderV3)
	origin   []byte
	carrying int
}

func (v *qualSP222LateVerifier) Verify(header data.HeaderHandler) error {
	v.calls++
	if h, ok := header.(*block.HeaderV3); ok && v.carrying == 0 {
		for _, result := range h.ExecutionResults {
			if result != nil && result.BaseExecutionResult != nil && bytes.Equal(result.BaseExecutionResult.HeaderHash, v.origin) {
				v.carrying = v.calls
			}
		}
	}
	if v.calls == v.at {
		if v.fail != nil {
			return v.fail
		}
		if h, ok := header.(*block.HeaderV3); ok && v.change != nil {
			v.change(h)
		}
	}
	return v.HeaderIntegrityVerifier.Verify(header)
}

// nativeOriginSCRReferences lists the origin's references from the carrying
// header that the canonical read decoded and authenticated (DEFECTS item 42:
// it no longer decodes that header's bytes a second time), and it keeps its
// own guards on that header: it requires exactly one execution result of the
// origin. With the product's deterministic dependencies the authenticated
// header always has exactly one (the read refuses any other count), so no
// input reaches those guards. Here the reader's header-integrity verifier is
// hand-built to answer differently on the call that verifies the carrying
// header - without any product change:
//   - failing: the function returns that failure, no value, no references;
//   - leaving the decoded header without the origin's execution result, and
//     with a second result of the same origin: refused as an invalid witness,
//     by the function's own count.
//
// The third guard of the function - a miniblock header handler that is not
// the concrete type - is not reachable this way: the core type's accessor
// builds the handlers from concrete values itself.
func TestQualSP222OriginReferencesGuardTheAuthenticatedHeader(t *testing.T) {
	// Which call of the verifier is the carrying header's, in one successful call.
	f, expected := newQualOriginReferencesFixture(t)
	counting := &qualSP222LateVerifier{HeaderIntegrityVerifier: f.reader.integrity, origin: f.items[0].candidate.origin}
	f.reader.integrity = counting
	value, refs, err := readQualOriginReferences(f, f.limit-f.budget)
	require.NoError(t, err)
	require.Equal(t, f.expected, value)
	requireQualReferenceList(t, expected, refs)
	carrying := counting.carrying
	require.NotZero(t, carrying, "the read verifies the carrying header")

	late := errors.New("late integrity failure")
	for label, verifier := range map[string]*qualSP222LateVerifier{
		"the carrying header's verification fails": {at: carrying, fail: late},
		"the authenticated header has no result of the origin": {at: carrying, change: func(h *block.HeaderV3) {
			h.ExecutionResults = nil
		}},
		"the authenticated header has two results of the origin": {at: carrying, change: func(h *block.HeaderV3) {
			h.ExecutionResults = append(h.ExecutionResults, h.ExecutionResults[0])
		}},
	} {
		f, _ = newQualOriginReferencesFixture(t)
		verifier.HeaderIntegrityVerifier = f.reader.integrity
		f.reader.integrity = verifier
		value, refs, err = readQualOriginReferences(f, f.limit-f.budget)
		require.GreaterOrEqual(t, verifier.calls, carrying, "%s: the changed answer was given", label)
		if verifier.fail != nil {
			require.Same(t, late, err, label)
		} else {
			require.ErrorIs(t, err, ErrInvalidAccountWitness, label)
		}
		require.Nil(t, value, label)
		require.Nil(t, refs, label)
	}
}
