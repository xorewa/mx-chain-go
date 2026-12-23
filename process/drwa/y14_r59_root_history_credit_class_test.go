package drwa

import (
	"bytes"
	"errors"
	"testing"

	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY14R59RootCompletedCreditPreservesNativeDecoderFailure(t *testing.T) {
	mapping := r04TestMapping(t, 4096)
	codec := mapping.codec
	selection := []byte("TEST-ONLY selected native root history")
	binding := []byte("TEST-ONLY exact phase binding")
	key := []byte("TEST-ONLY retained credit key")
	origin := bytes.Repeat([]byte{0x31}, codec.hasher.Size())
	raw, err := codec.frameBatch(true, codec.hasher.Compute(string(selection)), binding, []byte{1}, origin)
	require.NoError(t, err)
	read := rootNativeCommittedObservation{
		selected: RootSelectedRecord{Shards: []uint32{0}, CreditKeys: [4][]byte{key},
			PhaseBindings: [4][]byte{binding}},
		selection: selection, phase: RootFenceTargetReadiness,
		progress: &RootTransitionProgress{},
	}
	read.commitments[0] = codec.hasher.Compute(string(raw))
	tracker := &trieMock.DataTrieTrackerStub{RetrieveValueCalled: func(actual []byte) ([]byte, uint32, error) {
		require.Equal(t, key, actual)
		return bytes.Clone(raw), 0, nil
	}}
	cause := errors.New("test-only completed root credit decoder unavailable")
	marsh := codec.marshaller
	faulting := &y14R59RootHistoryFaultMarshaller{Marshalizer: marsh, selected: raw, at: 1,
		fault: vm.DRWALocalRecordFault("test-only completed credit decoder", cause)}
	codec.marshaller = faulting
	defer func() { codec.marshaller = marsh }()
	err = rootNativeVerifyCompletedCredits(codec, tracker, read)
	require.True(t, faulting.hit, "the real framed credit reached native batch decoding")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
