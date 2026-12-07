package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The C01 decoder interprets inert policy data only; no retained CEB,
// appointment, effect or current-policy decision is constructed.
func TestDep2C01DetachedCodecConfiguration(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	body := &cebBody{
		tokenType: uint32(core.Fungible), closurePlan: []byte("preserve-and-close"),
		transferMode: fields.transferMode, capabilityMatrix: fields.capabilityMatrix, eligibilityPolicy: fields.eligibilityPolicy,
	}
	result, err := decodeC01PolicyData(nil, body)
	require.ErrorIs(t, err, errCEBBody)
	require.Nil(t, result)
	result, err = decodeC01PolicyData(codec, body)
	require.NoError(t, err)
	require.Equal(t, "gated-direct", result.transferMode)
	require.EqualValues(t, 100, result.maxBeneficialUnits)
	// An incomplete detached policy field is not the selected grammar.
	incomplete := *body
	incomplete.transferMode = nil
	result, err = decodeC01PolicyData(codec, &incomplete)
	require.ErrorIs(t, err, errCEBBody)
	require.Nil(t, result)
	result, err = decodeC01PolicyData(codec, nil)
	require.ErrorIs(t, err, errCEBBody)
	require.Nil(t, result)
}
