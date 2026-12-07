//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Decision230 is an exact detached synthetic development selection only.
// The fixture is not a production profile or an authorization input. Its
// expected member bytes were assembled independently of the Go builder.
func TestQualM8OrdinaryDecision230NeutralCatalogue(t *testing.T) {
	input, err := os.ReadFile("testdata/decision230/construction_request.json")
	require.NoError(t, err)
	expectedRaw, err := os.ReadFile("testdata/decision230/expected_members.json")
	require.NoError(t, err)
	var expected drwa.M8PublicMemberBytes
	require.NoError(t, json.Unmarshal(expectedRaw, &expected))
	require.Len(t, expected.Registry, 1125)
	require.Len(t, expected.Catalogue, 2942)
	require.Equal(t, "271ecc12af8a4551dbab45debf8ee66a2684ca2a38e58f21378fdf128cc9d770", fmt.Sprintf("%x", sha256.Sum256(input)))
	require.Equal(t, "c926ce074f7705f72943bf17536ac469ecca0090894e90051385e469b459a757", fmt.Sprintf("%x", sha256.Sum256(expected.Registry)))
	require.Equal(t, "93583c11fcafef93c3e9c186f521b13b9d90ee74baf567a779dc21bf9870fdc2", fmt.Sprintf("%x", sha256.Sum256(expected.Catalogue)))

	var request bindingRequest
	require.NoError(t, decodeOne(bytes.NewReader(input), &request))
	var response bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(input), &response))
	var result m8RegistryResult
	require.NoError(t, json.Unmarshal(response.Bytes(), &result))
	require.Equal(t, "development_structural_readback_not_release_acceptance", result.Disposition)
	require.Equal(t, &expected, result.ConstructedMembers)
	require.Equal(t, request.M8Registry.Declaration, result.PublicDeclaration)
	require.Equal(t, sha256.Sum256(expected.Registry), result.Descriptor.RegistryDigest)
	require.Equal(t, sha256.Sum256(expected.Catalogue), result.Descriptor.CatalogueDigest)
	require.Equal(t, request.M8Registry.Declaration.Data.Schemas[1], result.Descriptor.Schema)
	require.Nil(t, result.Compatibility)
	require.NotNil(t, result.OrdinaryMetadata)
	require.Equal(t, uint64(10000), result.OrdinaryMetadata.NativeRoyaltyDomain.Maximum)
	require.Len(t, result.OrdinaryMetadata.NativeProducers, 8)
	fields := make(map[string]drwa.M8PublicFieldDescriptor)
	for _, field := range result.Descriptor.Schema.Fields {
		fields[field.ID] = field
	}
	for _, field := range result.OrdinaryMetadata.Fields {
		require.NotNil(t, field.Descriptor)
		require.Equal(t, fields[field.SelectedFieldID], *field.Descriptor)
	}
	require.Equal(t, uint8(2), fields["royalties"].MutationClass)
	require.Equal(t, uint8(3), fields["royalties"].FreezeAnchor)
	// No selected commitment or URI in THIS detached synthetic fixture.
	require.True(t, fields["hash"].Prohibited)
	require.True(t, fields["uris"].Prohibited)

	// Bind the existing, hash-locked detached source to the subsequently
	// integrated Name codec and native whole-field arithmetic. The input
	// fixture, selected member bytes and absent commitment/URI stay unchanged.
	require.Equal(t, []string{"SYNTHETIC_ONLY"}, fields["name"].Type.EnumIDs)
	require.Nil(t, result.OrdinaryMetadata.PublicName)
	require.Nil(t, result.OrdinaryMetadata.NativeWireMeasurement)
	request.M8Registry.OrdinaryMetadata.PublicName = &drwa.M8OrdinaryPublicNameInput{
		Labels:     []esdtmetadata.NativeLabelEntry{{ID: "SYNTHETIC_ONLY", Value: []byte("SYNTHETIC_ONLY")}},
		SelectedID: "SYNTHETIC_ONLY",
	}
	request.M8Registry.OrdinaryMetadata.NativeWireBounds = &esdtmetadata.NativeMetadataWireBounds{
		Nonce:           1,
		NameBytes:       fields["name"].MaximumValueBytes,
		CreatorBytes:    fields["creator"].Type.WidthBytes,
		Royalties:       uint32(result.OrdinaryMetadata.NativeRoyaltyDomain.Maximum),
		AttributesBytes: fields["attributes"].MaximumValueBytes,
	}
	boundRequest, err := json.Marshal(request)
	require.NoError(t, err)
	response.Reset()
	require.NoError(t, bind(bytes.NewReader(boundRequest), &response))
	var bound m8RegistryResult
	require.NoError(t, json.Unmarshal(response.Bytes(), &bound))
	require.Equal(t, &expected, bound.ConstructedMembers)
	require.Equal(t, result.Descriptor, bound.Descriptor)
	name := bound.OrdinaryMetadata.PublicName
	require.NotNil(t, name)
	require.True(t, name.Compiled && name.SelectionFound && name.DeclaredEnumIDsMatch)
	require.Equal(t, []byte("SYNTHETIC_ONLY"), name.NativeValue)
	require.Equal(t, uint64(14), name.MaximumValueBytes)
	require.Equal(t, uint64(16), name.MaximumFieldBytes)
	measurement := bound.OrdinaryMetadata.NativeWireMeasurement
	require.NotNil(t, measurement)
	require.True(t, measurement.Representable)
	require.Equal(t, esdtmetadata.NativeMetadataWireSize{
		Nonce: 2, Name: 16, Creator: 34, Royalties: 3, Attributes: 37, Total: 92,
	}, measurement.Size)
	require.Equal(t, result.Descriptor.Schema.MaximumEncodedBytes, measurement.Size.Total)
	require.Nil(t, bound.OrdinaryMetadata.CreatorMeasurement)
	require.Nil(t, bound.OrdinaryMetadata.PublicReferences)
	require.Nil(t, bound.OrdinaryMetadata.PublicDisclosure)

	// Existing raw-member consumer resolves the same nested component, not
	// an additional per-programme schema or a latest-version fallback.
	req := request.M8Registry
	decl := req.Declaration
	req.Declaration = nil
	req.OrdinaryMetadata = nil
	req.Registry, req.Catalogue = expected.Registry, expected.Catalogue
	req.Schema = decl.Data.Schemas[0].Identity
	payload, err := json.Marshal(request)
	require.NoError(t, err)
	response.Reset()
	require.NoError(t, bind(bytes.NewReader(payload), &response))
	var nested m8RegistryResult
	require.NoError(t, json.Unmarshal(response.Bytes(), &nested))
	require.Equal(t, decl.Data.Schemas[0], nested.Descriptor.Schema)
	require.Equal(t, result.Descriptor.RegistryDigest, nested.Descriptor.RegistryDigest)
	require.Equal(t, result.Descriptor.CatalogueDigest, nested.Descriptor.CatalogueDigest)
	require.Equal(t, decl, nested.PublicDeclaration)
	require.Nil(t, nested.ConstructedMembers)

	// The adopted detached option provides ordered Batch attribute values
	// inside the native metadata DTO. The positive value checks bind the
	// actual component/member limits, without executing a native operation
	// or making an authorization/admission decision.
	component := make(map[string]drwa.M8PublicFieldDescriptor)
	for _, field := range nested.Descriptor.Schema.Fields {
		component[field.ID] = field
	}
	codec := &marshal.GogoProtoMarshalizer{}
	marker := []byte(component["fixture_marker"].Type.EnumIDs[0])
	creator := bytes.Repeat([]byte{1}, int(fields["creator"].Type.WidthBytes)) // inert DTO fixture, not an account
	for _, mode := range component["fixture_display_mode"].Type.EnumIDs {
		for _, units := range []uint64{0, 1000} {
			attribute := &batch.Batch{Data: [][]byte{marker, []byte(mode), binary.BigEndian.AppendUint64(nil, units)}}
			attributeWire, err := codec.Marshal(attribute)
			require.NoError(t, err)
			require.Equal(t, nested.Descriptor.Schema.MaximumEncodedBytes, uint64(len(attributeWire)))
			require.Equal(t, fields["attributes"].MaximumValueBytes, uint64(len(attributeWire)))
			var attributeCopy batch.Batch
			require.NoError(t, codec.Unmarshal(&attributeCopy, attributeWire))
			require.Equal(t, attribute, &attributeCopy)
			for _, royalty := range []uint32{0, 10000} {
				dto := &esdt.MetaData{Nonce: 1, Name: []byte(fields["name"].Type.EnumIDs[0]), Creator: creator, Royalties: royalty, Attributes: attributeWire}
				wire, err := codec.Marshal(dto)
				require.NoError(t, err)
				require.LessOrEqual(t, uint64(len(wire)), result.Descriptor.Schema.MaximumEncodedBytes)
				if royalty == 10000 {
					require.Equal(t, result.Descriptor.Schema.MaximumEncodedBytes, uint64(len(wire)))
				}
				var dtoCopy esdt.MetaData
				require.NoError(t, codec.Unmarshal(&dtoCopy, wire))
				require.Equal(t, dto, &dtoCopy)
			}
		}
	}
}
