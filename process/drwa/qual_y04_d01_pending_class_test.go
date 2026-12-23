package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY04D01SelectedStateFaultRetainsClassAtConsumer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault error
		class vm.DRWAErrorClass
	}{
		{"pending", vm.DRWAWorkPending(errors.New("test selected D01 state still loading")), vm.DRWAPending},
		{"raw closing store", core.ErrDBIsClosed, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			history := &qualR24S03HistoryFixture{}
			s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
			source, ok := s.finality.args.Source.(*sp222Source)
			require.True(t, ok)
			native := &qualR24S03SelectedStateFixture{sp222Source: source, failure: tc.fault}
			s.finality.args.Source = native
			s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
			root, journal := qualSP224State(t, w.store)
			transition, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.Empty(t, transition)
			require.ErrorIs(t, err, tc.fault)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.class == vm.DRWAPending {
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			}
			after, afterJournal := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
