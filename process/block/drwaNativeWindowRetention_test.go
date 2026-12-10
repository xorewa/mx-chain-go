package block

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type r17WindowOwner struct {
	pins    []r17NativeWrite
	faults  []error
	failure error
}

func (o *r17WindowOwner) PinNativeWindowRecord(unit dataRetriever.UnitType, h data.HeaderHandler, hash, raw []byte, _ data.HeaderHandler, _ []byte) error {
	o.pins = append(o.pins, r17NativeWrite{unit, string(hash), string(raw), h.GetEpoch()})
	return o.failure
}
func (o *r17WindowOwner) AdvanceNativeWindow(data.HeaderHandler, []byte) error { return o.failure }
func (o *r17WindowOwner) RecordNativeWindowFault(err error)                    { o.faults = append(o.faults, err) }

type r17WindowImport struct{ owner *r17WindowOwner }

func (i *r17WindowImport) BeginBlock(data.HeaderHandler, []byte) error              { return nil }
func (i *r17WindowImport) EndBlock(bool)                                            {}
func (i *r17WindowImport) IsInterfaceNil() bool                                     { return i == nil }
func (i *r17WindowImport) NativeWindowRetention() process.DRWANativeWindowRetention { return i.owner }

func TestQualR17SP222NativeWindowWriterBinding(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	fixture, hash := r22NativeBlockWriterFixture(t)
	run := func(owner *r17WindowOwner) []r17NativeWrite {
		if owner == nil {
			return fixture(nil)
		}
		return fixture(func(bp *baseProcessor) { bp.drwaFinalityImport = &r17WindowImport{owner} })
	}

	ordinary := run(nil)
	require.Len(t, ordinary, 7)
	owner := &r17WindowOwner{}
	observed := run(owner)
	require.Equal(t, ordinary, observed)
	writeR22NativeBlockWriterTranscript(t, observed)
	require.Equal(t, []r17NativeWrite{ordinary[1], ordinary[2], ordinary[4], ordinary[5], ordinary[6]}, owner.pins)
	require.Empty(t, owner.faults)
	// Ordinary fixture fees must traverse the real save owner unchanged, both
	// into the native epoch writer and into the retention capability.
	for _, write := range []r17NativeWrite{ordinary[6], owner.pins[4]} {
		require.Equal(t, dataRetriever.ExecutionResultsUnit, write.unit)
		require.Equal(t, string(hash), write.key)
		decoded := &block.ExecutionResult{}
		require.NoError(t, mar.Unmarshal(decoded, []byte(write.raw)))
		require.Equal(t, big.NewInt(31), decoded.AccumulatedFees)
		require.Equal(t, big.NewInt(3), decoded.DeveloperFees)
		require.Equal(t, uint64(13), decoded.GetGasUsed())
	}
	faulty := &r17WindowOwner{failure: vm.ErrDRWAExecution}
	require.Equal(t, ordinary, run(faulty))
	require.Len(t, faulty.faults, 5)
	for _, err := range faulty.faults {
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
}
