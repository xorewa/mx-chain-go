package processing

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC-TEST: factory attachment names a private graph; it grants no
// appointment, class, purpose or positive activation.
func TestQualX39SP223PrivateFactoryAttachmentIsOnceAndBeforeFinality(t *testing.T) {
	pcf := &processComponentsFactory{}
	require.ErrorIs(t, pcf.AttachDRWAPrivateProducerInputs(nil), drwa.ErrNativePrivateProducerInputs)
	in := &drwa.NativePrivateProducerInputs{RequalificationClass: []byte("synthetic P07")}
	require.NoError(t, pcf.AttachDRWAPrivateProducerInputs(in))
	require.NotSame(t, in, pcf.drwaPrivateProducerInputs)
	in.RequalificationClass[0] ^= 1
	require.Equal(t, []byte("synthetic P07"), pcf.drwaPrivateProducerInputs.RequalificationClass)
	require.ErrorIs(t, pcf.AttachDRWAPrivateProducerInputs(in), drwa.ErrNativePrivateProducerInputs)
	var absent *processComponentsFactory
	require.ErrorIs(t, absent.AttachDRWAPrivateProducerInputs(in), drwa.ErrNativePrivateProducerInputs)
}

// An attached but incomplete package cannot invoke the legacy C7 callback
// and cannot publish native inception on a scoped metachain factory.
func TestQualX39SP223PrivateFactoryRefusesIncompletePackageWithoutFallback(t *testing.T) {
	genesis, _ := qualSP238HGenesis(t)
	called := false
	adapter := &x15C7AdapterRefusals{t: t, meta: func(*drwa.SetupOperations) (drwa.NativeSetupInceptionLeaseOwner, error) {
		called = true
		return func(*drwa.RollbackContainment) (*drwa.SetupCurrentFenceVerifier, drwa.NativeSetupInceptionEvidence, error) {
			return nil, nil, drwa.ErrNativePrivateProducerInputs
		}, nil
	}}
	world := qualSP238HLeaseNewWithFeeOwner(t, genesis, nil, nil, func(pcf *processComponentsFactory) {
		pcf.drwaActivationInputs.synthetic = true
		pcf.drwaC7Sources = adapter
	})
	pcf := world.node.pcf
	require.NotNil(t, pcf.drwaC7Activation)
	pcf.drwaC7Sources = nil
	require.NoError(t, pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations))
	pcf.drwaC7Sources = adapter
	activation := pcf.drwaC7Activation
	pcf.drwaC7Activation = nil
	require.ErrorIs(t, pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations), drwa.ErrNativeC7Binding)
	pcf.drwaC7Activation = activation
	called = false
	raw := []byte("SYNTHETIC-TEST pinned C7 bundle bytes")
	pcf.drwaC7Sources = &c7BundleSources{raw: bytes.Clone(raw), verified: true}
	pcf.drwaPrivateProducerInputs = &drwa.NativePrivateProducerInputs{C7RawSHA256: sha256.Sum256(raw)}
	err := pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "protected GAS host missing")
	require.False(t, called)

	pcf.drwaC7Sources = &c7BundleSources{raw: append(bytes.Clone(raw), '\n'), verified: true}
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "selected C7 raw bundle pin mismatch")
	pcf.drwaC7Sources = (*c7BundleSources)(nil)
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
}
