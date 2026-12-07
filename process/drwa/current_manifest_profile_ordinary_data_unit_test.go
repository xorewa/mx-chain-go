package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Inert data only: no CEB is installed, no authority is enrolled, and no
// manifest/profile interpretation, scope selection or readiness is claimed.
func TestOrdinaryManifestProfileDataProjection(t *testing.T) {
	hash := blake2b.NewBlake2b()
	material := []byte("ordinary opaque profile material")
	ref := LocalDependencyReference{Kind: []byte(cebManifestKind), ID: []byte("ordinary profile"),
		Version: []byte("version"), Hash: hash.Compute(string(material))}
	body := &cebBody{token: []byte("ordinary-data"), epoch: 1, manifest: ref}
	current := &currentLocalView{
		owner: &currentLocalDependencies{codec: &registrationRecords{hasher: hash}},
		token: body.token, epoch: body.epoch,
		references: []currentLocalReference{
			{kind: []byte("ordinary dependency")},
			{kind: ref.Kind, id: ref.ID, version: ref.Version, hash: ref.Hash},
			{kind: []byte("another dependency")},
		},
		materials: [][]byte{[]byte("pointer"), []byte("body"), []byte("before"), material, []byte("after")},
	}
	data, err := readCurrentManifestProfileData(current, body)
	require.NoError(t, err)
	require.Equal(t, ref, data.reference)
	require.Equal(t, material, data.material)
	// The selector receives detached copies and cannot modify the retained view.
	data.material[0] = 'X'
	data.reference.ID[0] = 'X'
	require.Equal(t, []byte("ordinary opaque profile material"), material)
	require.Equal(t, []byte("ordinary profile"), ref.ID)
}

// Exercise the existing CEB data decoder and manifest projection together
// across the seven native families and both terminal-plan data values. This
// is detached data only: no fixture is installed or submitted to any
// authority, readiness, lifecycle, holder or supply consumer.
func TestOrdinaryManifestProfileDataThroughCEBDecoder(t *testing.T) {
	families := []struct {
		name string
		kind core.ESDTType
	}{
		{"fungible", core.Fungible},
		{"nftv2", core.NonFungibleV2},
		{"sft", core.SemiFungible},
		{"meta", core.MetaFungible},
		{"dynamic_nft", core.DynamicNFT},
		{"dynamic_sft", core.DynamicSFT},
		{"dynamic_meta", core.DynamicMeta},
	}
	codec := &registrationRecords{hasher: blake2b.NewBlake2b(), marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	decoder, err := newCEBDecoder(codec)
	require.NoError(t, err)
	for i, family := range families {
		for _, plan := range []string{"preserve-and-close", "burn-and-retire"} {
			t.Run(family.name+"/"+plan, func(t *testing.T) {
				fixture := sp238NewCEB(t, "SAMPLE-abcdef", uint64(i+1), plan, func(b *cebBody) {
					b.tokenType = uint32(family.kind)
				})
				decoded, err := decodeCEB(codec, fixture.raw)
				require.NoError(t, err)
				require.EqualValues(t, family.kind, decoded.tokenType)
				require.Equal(t, plan, string(decoded.closurePlan))
				refs, err := decoder.Dependencies(fixture.raw)
				require.NoError(t, err)
				require.Equal(t, fixture.references, refs)
				current := &currentLocalView{
					owner: &currentLocalDependencies{codec: codec},
					token: decoded.token, epoch: decoded.epoch,
					body:      fixture.raw,
					materials: [][]byte{[]byte("detached fixture pointer"), fixture.raw},
				}
				var expected []byte
				for j, ref := range refs {
					material := fixture.materials[j]
					require.NoError(t, decoder.VerifyDependency(ref, material))
					current.references = append(current.references, currentLocalReference{kind: ref.Kind, id: ref.ID, version: ref.Version, hash: ref.Hash})
					current.materials = append(current.materials, material)
					if string(ref.Kind) == cebManifestKind {
						expected = material
					}
				}
				require.NotEmpty(t, expected)
				data, err := readCurrentManifestProfileData(current, decoded)
				require.NoError(t, err)
				require.Equal(t, fixture.body.manifest, data.reference)
				require.Equal(t, expected, data.material)
			})
		}
	}
}
