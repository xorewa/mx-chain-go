package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY14R59RootPriorFencePreservesNativeCodecFailure(t *testing.T) {
	source, mapping := x54TestOnlyRootSelection(t)
	first := source.selected
	firstOld, err := mapping.version(first.Old)
	require.NoError(t, err)
	firstTarget, err := mapping.version(first.Target)
	require.NoError(t, err)
	priorClear, err := mapping.fence(r04TransitionFields{
		transition: first.TransitionID, old: firstOld.ref, target: firstTarget.ref,
	}, false)
	require.NoError(t, err)
	third := first.Target
	third.version = 3
	third.predecessor = &firstTarget.ref
	_, err = mapping.version(third)
	require.NoError(t, err)
	selected := RootSelectedRecord{Old: first.Target, Target: third,
		TransitionID: r04TestDigest("TEST-ONLY second root transition"), PriorFence: priorClear}
	codec := mapping.codec
	history := &NativeRootCommittedHistory{prior: &holderPriorReader{codec: codec}}
	read := rootNativeCommittedObservation{selected: selected}
	for _, tc := range []struct {
		name string
		at   int
	}{
		{"predecessor reference", 3},
		{"old reference", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test-only predecessor reference encoder unavailable")
			marsh := codec.marshaller
			faulting := &y14R59RootHistoryEncodeFault{Marshalizer: marsh,
				tag: []byte{byte(RootDrwaAuthAdmin)}, fields: 4, at: tc.at,
				fault: vm.DRWALocalRecordFault("test-only predecessor reference encoder", cause)}
			codec.marshaller = faulting
			defer func() { codec.marshaller = marsh }()
			err := history.verifyNativeRecords(nil, read)
			require.True(t, faulting.hit, "valid version-two selection reached the nominated reference encoder")
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
	t.Run("retained predecessor fence", func(t *testing.T) {
		cause := errors.New("test-only predecessor fence decoder unavailable")
		marsh := codec.marshaller
		faulting := &y14R59RootHistoryFaultMarshaller{Marshalizer: marsh, selected: priorClear, at: 1,
			fault: vm.DRWALocalRecordFault("test-only predecessor fence decoder", cause)}
		codec.marshaller = faulting
		defer func() { codec.marshaller = marsh }()
		err := history.verifyNativeRecords(nil, read)
		require.True(t, faulting.hit, "valid retained predecessor fence reached native decoding")
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}
