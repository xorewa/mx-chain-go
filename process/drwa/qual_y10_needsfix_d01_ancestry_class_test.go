package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01SelectedAncestryStoreFaultKeepsClass(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)

	source := s.finality.args.Source
	fault := &qualR24S03HaltHistory{FinalityEvidenceSource: source, failure: storage.ErrDBIsClosed}
	s.finality.args.Source = fault
	defer func() { s.finality.args.Source = source }()
	refusal := s.VerifyCanonicalD01Currentization(w.ctx, request)
	require.Equal(t, 1, fault.calls, "the native selected-ancestry source was read")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	after, count = qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
