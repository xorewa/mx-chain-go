package esdtmetadata_test

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// Independent synthetic report snapshots: collection role labels and per-nonce
// metadata have separate wire records. No mutation of native state is made.
func TestQualSP251OrdinaryPairedReportReadback(t *testing.T) {
	families := []string{core.NonFungibleESDTv2, core.DynamicNFTESDT, core.SemiFungibleESDT,
		core.MetaESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			registry := &systemSmartContracts.ESDTDataV2{
				TokenName: []byte("Sample collection"), TickerName: []byte("SAMPLE"),
				TokenType: []byte(family), MintedValue: big.NewInt(20), BurntValue: big.NewInt(2),
				SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: []byte("report-address"), Roles: [][]byte{[]byte("display-label")}}},
			}
			nonce := &esdt.MetaData{Nonce: 7, Name: []byte("Sample item"), Creator: []byte("sample creator"),
				Royalties: 175, Hash: []byte("sample hash"), Attributes: []byte{1, 0, 2},
				URIs: [][]byte{[]byte("sample uri 2"), []byte("sample uri 1")}}
			regWire, err := registry.Marshal()
			require.NoError(t, err)
			metaWire, err := nonce.Marshal()
			require.NoError(t, err)

			// Reconstruct an independently captured metadata report with a new
			// name. The corresponding collection report bytes are unchanged.
			var newMetadata esdt.MetaData
			require.NoError(t, newMetadata.Unmarshal(metaWire))
			newMetadata.Name = []byte("Second sample item")
			newMetaWire, err := newMetadata.Marshal()
			require.NoError(t, err)
			var readRegistry systemSmartContracts.ESDTDataV2
			require.NoError(t, readRegistry.Unmarshal(regWire))
			require.Equal(t, registry, &readRegistry)
			var readMetadata esdt.MetaData
			require.NoError(t, readMetadata.Unmarshal(newMetaWire))
			wantMetadata := *nonce
			wantMetadata.Name = []byte("Second sample item")
			require.Equal(t, &wantMetadata, &readMetadata)
			require.NotEqual(t, metaWire, newMetaWire)

			// Independently captured report labels change, not nonce data.
			readRegistry.SpecialRoles[0].Roles = [][]byte{[]byte("second display label"), []byte("display-label")}
			newRegWire, err := readRegistry.Marshal()
			require.NoError(t, err)
			var pairedRegistry systemSmartContracts.ESDTDataV2
			require.NoError(t, pairedRegistry.Unmarshal(newRegWire))
			require.Equal(t, &readRegistry, &pairedRegistry)
			require.NotEqual(t, regWire, newRegWire)
			stillMetadata, err := readMetadata.Marshal()
			require.NoError(t, err)
			require.Equal(t, newMetaWire, stillMetadata)

			var originalRegistry systemSmartContracts.ESDTDataV2
			var originalMetadata esdt.MetaData
			require.NoError(t, originalRegistry.Unmarshal(regWire))
			require.NoError(t, originalMetadata.Unmarshal(metaWire))
			require.Equal(t, registry, &originalRegistry)
			require.Equal(t, nonce, &originalMetadata)
			t.Logf("ordinary-paired-report %s %x %x %x %x", family,
				sha256.Sum256(regWire), sha256.Sum256(metaWire), sha256.Sum256(newRegWire), sha256.Sum256(newMetaWire))
		})
	}
}
