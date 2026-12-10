package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Component observer of the actual native pruning call. The concrete
// classified factory retention capability is qualified separately.
type r22PruneObserver struct {
	advances int
	faults   []error
	failure  error
}

func (o *r22PruneObserver) IsInterfaceNil() bool                                     { return o == nil }
func (*r22PruneObserver) BeginBlock(data.HeaderHandler, []byte) error                { return nil }
func (*r22PruneObserver) EndBlock(bool)                                              {}
func (o *r22PruneObserver) NativeWindowRetention() process.DRWANativeWindowRetention { return o }
func (*r22PruneObserver) PinNativeWindowRecord(dataRetriever.UnitType, data.HeaderHandler, []byte, []byte, data.HeaderHandler, []byte) error {
	return nil
}
func (o *r22PruneObserver) AdvanceNativeWindow(data.HeaderHandler, []byte) error {
	o.advances++
	return o.failure
}
func (o *r22PruneObserver) RecordNativeWindowFault(err error) {
	o.faults = append(o.faults, err)
}

func TestQualR22SP222NativePruneWithWindowObservation(t *testing.T) {
	want := r22NativePruneTranscript(t, nil)
	for _, tc := range []struct {
		name    string
		failure error
		faults  int
	}{
		{name: "available"},
		{name: "unavailable", failure: vm.ErrDRWAExecution, faults: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observer := &r22PruneObserver{failure: tc.failure}
			got := r22NativePruneTranscript(t, func(args *blproc.ArgShardProcessor) {
				args.DRWAFinalityImport = observer
			})
			require.Equal(t, want, got)
			require.Equal(t, 1, observer.advances)
			require.Len(t, observer.faults, tc.faults)
			for _, err := range observer.faults {
				require.ErrorIs(t, err, tc.failure)
			}
			if tc.failure == nil {
				r22WritePruneTranscript(t, got)
			}
		})
	}
}
