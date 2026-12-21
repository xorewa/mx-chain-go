package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I2, entry 316 (the wrong-direction class of the holder decision
// cause enumeration): three causes of this node's own execution context
// were the public ErrHolderDecisionAdmission. A node whose context changed
// would publish a refusal another node does not: the N-1 consensus split.
// Each is decided at its source as S3 (vm.DRWAContextChanged), node-local
// with its cause kept, never public.

// (1) verifyReadOnlyNativeState: a read-only verification that changed this
// node's native journal or root.
func TestQualLaneI2ReadOnlyMutationIsTheNodesContext(t *testing.T) {
	journal := 0
	store := &stateMock.AccountsStub{
		RootHashCalled:   func() ([]byte, error) { return []byte{byte(journal)}, nil },
		JournalLenCalled: func() int { return journal },
	}
	stores := []state.AccountsAdapter{store}
	content := errors.New("TEST ONLY verification refusal")
	for name, verify := range map[string]func() error{
		"mutation only":              func() error { journal++; return nil },
		"mutation and a refusal":     func() error { journal++; return content },
		"mutation and a public sent": func() error { journal++; return ErrHolderDecisionAdmission },
	} {
		got := verifyReadOnlyNativeState(stores, verify, ErrHolderDecisionAdmission)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got), name)
		require.ErrorIs(t, got, ErrHolderDecisionAdmission, "%s: the caller's sentinel is kept", name)
		require.False(t, errors.Is(holderDecisionOutcome(got), vm.ErrDRWADirectHolderRefused), "%s: never public", name)
	}
	// Control: no mutation keeps the verification's own answer.
	require.True(t, verifyReadOnlyNativeState(stores, func() error { return content }, ErrHolderDecisionAdmission) == content)
	require.NoError(t, verifyReadOnlyNativeState(stores, func() error { return nil }, ErrHolderDecisionAdmission))
}

// (2) holderPriorReader: the operation's evaluated header is not the block
// this node's prior reader captured.
func TestQualLaneI2HolderPriorReaderOtherBlockIsTheNodesContext(t *testing.T) {
	// Control: no captured parent is a genuinely absent native result, the
	// public refusal on every node (TestQualR24PublishedHolderPriorRootErrorsSYNTHETIC).
	_, none := (&holderPriorReader{}).withPriorSystemTrieModeRead(&HeaderTimeContext{}, true,
		func(state.DataTrieTracker) error { return nil }, func(e error) error { return e })
	require.True(t, none == ErrHolderDecisionAdmission)
	for name, r := range map[string]*holderPriorReader{
		"other captured block": {active: &holderPriorContext{executing: []byte("TEST ONLY other block")}},
		"other shard":          {shard: 1, active: &holderPriorContext{}},
	} {
		_, got := r.withPriorSystemTrieModeRead(&HeaderTimeContext{}, true, func(state.DataTrieTracker) error { return nil },
			func(e error) error { return e })
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got), name)
		require.ErrorIs(t, got, ErrHolderDecisionAdmission)
		require.False(t, errors.Is(holderDecisionOutcome(got), vm.ErrDRWADirectHolderRefused), name)
	}
}

// (3) the writer authority's repeat of the ingress header context read.
func TestQualLaneI2HolderAuthorityInactiveHeaderIsTheNodesContext(t *testing.T) {
	for name, source := range map[string]*claudeCovHeaderSource{
		"inactive": {err: ErrInactiveHeaderTime},
		"absent":   {},
	} {
		header, got := holderAuthorityHeader(source)
		require.Nil(t, header)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got), name)
		require.ErrorIs(t, got, ErrHolderDecisionAdmission)
		if source.err != nil {
			require.ErrorIs(t, got, source.err, "the cause is kept")
		}
		require.False(t, errors.Is(holderDecisionOutcome(got), vm.ErrDRWADirectHolderRefused), name)
	}
	active := &HeaderTimeContext{}
	header, err := holderAuthorityHeader(&claudeCovHeaderSource{header: active})
	require.NoError(t, err)
	require.Same(t, active, header)
}

// errCEBBody (c01PolicyData.go decodeC01PolicyData): no CEB admission path
// applies the C01 policy grammar before the holder reads it
// (interpretSyntheticC01Terminal has no caller; selectedC01ScopeData
// matches the manifest reference, CDA and FCA only), so a committed CEB
// with the selected scope and other policy sections reaches this match.
// It is the same on every node: the decision's ordinary refusal. A failure
// of the encoding service keeps its own class.
func TestQualLaneI2HolderC01PolicyMismatchIsAnOrdinaryRefusal(t *testing.T) {
	gate := sp238Gate(t, qualRegistrationStore(t, 0))
	for name, body := range map[string]*cebBody{
		"not fungible":      {tokenType: 7, closurePlan: []byte("preserve-and-close")},
		"other closure":     {closurePlan: []byte("TEST ONLY")},
		"other policy data": {closurePlan: []byte("preserve-and-close"), transferMode: []byte("TEST ONLY")},
	} {
		data, got := holderC01PolicyData(gate.codec, body)
		require.Nil(t, data)
		require.ErrorIs(t, got, ErrHolderDecisionAdmission, name)
		require.ErrorIs(t, got, errCEBBody, name)
		require.ErrorIs(t, holderDecisionOutcome(got), vm.ErrDRWADirectHolderRefused, name)
	}
	regular := gate.codec.marshaller
	gate.codec.marshaller = &f2CovMarshalFault{Marshalizer: regular, failAt: 1, err: errF2PriorUnavailable}
	_, got := holderC01PolicyData(gate.codec, &cebBody{closurePlan: []byte("preserve-and-close")})
	gate.codec.marshaller = regular
	require.Error(t, got)
	require.False(t, errors.Is(got, errCEBBody))
	require.False(t, errors.Is(got, ErrHolderDecisionAdmission), "an encoding failure is not the content refusal")
}
