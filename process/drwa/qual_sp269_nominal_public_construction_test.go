package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/stretchr/testify/require"
)

// S09, retained expected model lines 47-48: complete prospective public
// construction, not actual metadata execution, role or schema admission.
// Track every field independently of the production projection, over lawful
// full updates interleaved with ordinary URI append and replacement.
func TestQualSP269NominalS9PublicConstruction(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101, 256, 2026, 4421, 8191} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			caller := make([]byte, 32)
			for i := range caller {
				caller[i] = 8
			}
			type public struct {
				name, attrs, hash string
				royalties         uint32
				uris              []string
				updated           bool
			}
			want := public{"initial", "attributes", "initial hash", 10, []string{"uri-initial"}, false}
			asMetadata := func(p public) esdt.MetaData {
				creator := make([]byte, 32)
				if p.updated {
					copy(creator, caller)
				}
				uris := make([][]byte, len(p.uris))
				for i, uri := range p.uris {
					uris[i] = []byte(uri)
				}
				return esdt.MetaData{Nonce: 1, Name: []byte(p.name), Creator: creator, Royalties: p.royalties,
					Hash: []byte(p.hash), Attributes: []byte(p.attrs), URIs: uris}
			}
			actual := asMetadata(want)
			for step := 1; step <= 48; step++ {
				before := asMetadata(want)
				var function string
				args := [][]byte{[]byte("RWA-abcdef"), {1}}
				label := fmt.Sprintf("public-%d-%d", seed, step)
				switch (step + rng.Intn(3)) % 3 {
				case 0:
					function = core.ESDTMetaDataUpdate
					want.name, want.attrs, want.hash = "name-"+label, "attributes-"+label, "hash-"+label
					want.royalties = uint32(1 + rng.Intn(100))
					want.uris, want.updated = []string{"uri-" + label, "other-" + label}, true
					args = append(args, []byte(want.name), []byte{byte(want.royalties)}, []byte(want.hash), []byte(want.attrs),
						[]byte(want.uris[0]), []byte(want.uris[1]))
				case 1:
					function = core.BuiltInFunctionESDTNFTAddURI
					want.uris = append(want.uris, "uri-"+label)
					args = append(args, []byte("uri-"+label))
				case 2:
					function = core.ESDTSetNewURIs
					want.uris = []string{"uri-" + label}
					args = append(args, []byte(want.uris[0]))
				}
				next, _, _, err := metadataExpected(function, args, caller, actual)
				require.NoError(t, err, "seed=%d prefix=%d", seed, step)
				require.Equal(t, asMetadata(want), next, "seed=%d prefix=%d", seed, step)
				require.Equal(t, before, actual, "seed=%d prefix=%d predecessor", seed, step)
				actual = next
				t.Logf("S9 seed=%d observation=%d operation=%s uris=%d royalties=%d", seed, step, function, len(next.URIs), next.Royalties)
			}
		})
	}
}
