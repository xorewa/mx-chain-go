package processing

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// The labelled native identity fixture reaches both real owner boundaries.
// In ordinary builds no diagnostic source is sampled at either boundary.
// The qualification build uses the bound diagnostic source, not execution time.
func TestQualR24D16DiagnosticBoundary(t *testing.T) {
	f, identity, _ := sp259GenesisPreparationFixture(t)
	at := time.UnixMilli(1720000000123)
	early := d16qualification.OriginalStore(d16qualification.Binding{}, at, 0)
	samples := 0
	f.d16QualificationTransport = d16qualification.NewTransportWithDiagnosticSample(early, func() d16qualification.ObservationInstant {
		samples++
		return at.Add(time.Duration(samples) * time.Second)
	})

	loaded, err := f.prepareOriginalDRWAGenesis()
	require.NoError(t, err)
	require.Equal(t, identity.Header(), loaded.Header())
	header := &block.MetaBlock{}
	require.NoError(t, f.coreData.InternalMarshalizer().Unmarshal(header, loaded.Header()))
	unit, err := f.openFinalizedDRWAGenesis(loaded, header)
	require.NoError(t, err)
	require.Equal(t, identity.Domain(), unit.Domain())
	require.NoError(t, unit.Close())

	if d16qualification.Enabled {
		require.Equal(t, 2, samples)
	} else {
		require.Zero(t, samples)
	}
}
