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
	bundle, _, _ := x39SyntheticBundle(t)
	bundle.Kind = "C7"
	raw, pin, err := BuildC7Bundle(bundle)
	require.NoError(t, err)
	pcf.drwaC7Sources = &c7BundleSources{raw: bytes.Clone(raw), rawPin: pin, externalPin: true, verified: true}
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "selected C7 bundle has no same-lease P07/P11/GAS inputs")
	selected := drwa.NativePrivateProducerBinding{TokenID: bytes.Clone(bundle.CEB.Binding.TokenID),
		IntentID: bytes.Clone(bundle.CEB.Binding.IntentID), CEBHash: bytes.Clone(bundle.CEB.Binding.CEBHash),
		RosterSetID: bundle.CEB.Binding.RosterSetID, RosterVersion: bundle.CEB.Binding.RosterVersion}
	pcf.drwaPrivateProducerInputs = &drwa.NativePrivateProducerInputs{C7RawSHA256: sha256.Sum256(raw), SelectedC7: selected}
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "protected GAS host missing")
	require.False(t, called)

	pcf.drwaC7Sources = &c7BundleSources{raw: append(bytes.Clone(raw), '\n'), rawPin: pin, externalPin: true, verified: true}
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "selected C7 raw bundle pin mismatch")
	pcf.drwaC7Sources = &c7BundleSources{raw: bytes.Clone(raw), rawPin: pin, externalPin: true, verified: true}
	pcf.drwaPrivateProducerInputs.SelectedC7.RosterSetID = "SYNTHETIC-TEST foreign set"
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
	require.ErrorContains(t, err, "independently selected C7 token, intent, CEB or roster mismatch")
	pcf.drwaPrivateProducerInputs.SelectedC7 = selected
	pcf.drwaC7Sources = &c7BundleSources{raw: bytes.Clone(raw), rawPin: pin, verified: true}
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorContains(t, err, "selected C7 raw bundle pin mismatch")
	pcf.drwaC7Sources = (*c7BundleSources)(nil)
	err = pcf.bindDRWAC7Metachain(pcf.drwaSetupOperations)
	require.ErrorIs(t, err, drwa.ErrNativePrivateProducerInputs)
}
