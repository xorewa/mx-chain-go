package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The selected policy is exercised only as detached public data. This is not
// an admitted CEB, lifecycle observation, competent policy, proof or mint.
func TestQualF6Owner216P3SelectedPolicyData(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	body := &cebBody{tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close"),
		transferMode: fields.transferMode, capabilityMatrix: fields.capabilityMatrix, eligibilityPolicy: fields.eligibilityPolicy}
	view := lifecycleReadView{lifecycle: "SETUP", tokenType: uint32(core.Fungible)}
	require.NoError(t, verifyNativeInitialSupplyC01Capability(codec, body, view))
}
