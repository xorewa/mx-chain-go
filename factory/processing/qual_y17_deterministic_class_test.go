package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	drwaTime "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualY17MarshalFailureKeepsCauseAndClass(t *testing.T) {
	o := newQualT4Owner(t)
	cause := errors.New("synthetic marshal failure")
	o.source.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
		return nil, cause
	}}
	_, _, err := o.source.windowHeader(o.frontier, o.frontierHash)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestQualY09ReviewY17DeterministicCauseClasses(t *testing.T) {
	t.Run("header time", func(t *testing.T) {
		o := newQualT4Owner(t)
		o.frontier.TimestampMs = 0
		_, hash := o.encode(o.frontier)
		_, _, err := o.source.windowHeader(o.frontier, hash)
		require.ErrorIs(t, err, drwaTime.ErrUnavailableHeaderTime)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("last result", func(t *testing.T) {
		o := newQualT4Owner(t)
		o.frontier.LastExecutionResult = nil
		_, hash := o.encode(o.frontier)
		o.selected = hash
		_, _, err := o.source.registryWindowSnapshot(o.frontier, hash)
		require.ErrorIs(t, err, common.ErrNilLastExecutionResultHandler)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
	t.Run("registry data", func(t *testing.T) {
		o := newQualT4Owner(t)
		o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
			return nil, drwa.ErrInvalidRegistryDelta
		}
		_, _, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
		require.ErrorIs(t, err, drwa.ErrInvalidRegistryDelta)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	})
}
