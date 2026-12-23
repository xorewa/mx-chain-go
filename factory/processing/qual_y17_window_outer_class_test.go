package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	drwaTime "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualY11RetainedWindowTimestampKeepsHeaderTimeClass(t *testing.T) {
	o := newQualT4Owner(t)
	o.frontier.TimestampMs = 0
	raw, hash := o.encode(o.frontier)
	_, _, direct := o.source.windowHeader(o.frontier, hash)
	require.ErrorIs(t, direct, drwaTime.ErrUnavailableHeaderTime)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(direct))
	entry := finalityEvidencePin{Unit: dataRetriever.BlockHeaderUnit, Hash: hash, Record: raw}
	_, err := o.source.windowTimestamp(entry)
	require.ErrorIs(t, err, drwaTime.ErrUnavailableHeaderTime)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

func TestQualY11LegacyWindowPinKeepsHeaderTimeClass(t *testing.T) {
	o := newQualT4Owner(t)
	o.frontier.TimestampMs = 0
	raw, hash := o.encode(o.frontier)
	entry := finalityEvidencePin{Unit: dataRetriever.BlockHeaderUnit, Epoch: o.frontier.Epoch,
		Hash: hash, Record: raw, Consumers: [][]byte{o.source.windowConsumer(hash)}}
	o.source.retention.entries = []finalityEvidencePin{entry}
	err := o.source.verifyLegacyWindowPins()
	require.ErrorIs(t, err, drwaTime.ErrUnavailableHeaderTime)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}
