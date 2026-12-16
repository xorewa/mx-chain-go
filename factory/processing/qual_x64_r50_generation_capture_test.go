package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50GenerationCaptureOnlyPublishesBoundLiveReceipt(t *testing.T) {
	pcf := &processComponentsFactory{}
	managed, err := NewManagedProcessComponents(pcf)
	require.NoError(t, err)
	zero, role, err := managed.DRWAOriginalGenerationCapture()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Equal(t, [32]byte{}, zero)
	require.Zero(t, role)

	managed.processComponents = &processComponents{}
	pcf.drwaGeneratedCaptureBound = true
	zero, role, err = managed.DRWAOriginalGenerationCapture()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity, "a bound marker without provenance is not a receipt")
	require.Equal(t, [32]byte{}, zero)
	require.Zero(t, role)

	pcf.drwaGeneratedProvenancePin = [32]byte{1, 2, 3}
	pcf.drwaGeneratedOriginalRole = 2
	pin, role, err := managed.DRWAOriginalGenerationCapture()
	require.NoError(t, err)
	require.Equal(t, pcf.drwaGeneratedProvenancePin, pin)
	require.Equal(t, uint32(2), role)
	managed.processComponents = nil
	zero, role, err = managed.DRWAOriginalGenerationCapture()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity, "the receipt cannot outlive process components")
	require.Equal(t, [32]byte{}, zero)
	require.Zero(t, role)
}
