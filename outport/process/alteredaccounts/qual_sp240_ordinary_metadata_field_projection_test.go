package alteredaccounts

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Independent before/after public metadata DTOs. Fields are supplied by a
// test-only reporting fixture, not by executing any metadata operation.
func TestQualSP240OrdinaryMetadataFieldProjection(t *testing.T) {
	provider := &alteredAccountsProvider{addressConverter: testscommon.NewPubkeyConverterMock(4)}
	for _, family := range []struct {
		label string
		kind  core.ESDTType
	}{{"NonFungibleESDTv2", core.NonFungibleV2}, {"SemiFungibleESDT", core.SemiFungible},
		{"MetaESDT", core.MetaFungible}, {"DynamicNonFungibleESDT", core.DynamicNFT},
		{"DynamicSemiFungibleESDT", core.DynamicSFT}, {"DynamicMetaESDT", core.DynamicMeta}} {
		t.Run(family.label, func(t *testing.T) {
			before := func() *esdt.MetaData {
				return &esdt.MetaData{Nonce: 513, Name: []byte("Old"), Creator: []byte("make"), Royalties: 125,
					Hash: []byte{0, 1}, Attributes: []byte("blue"), URIs: [][]byte{[]byte("a"), []byte("b"), []byte("a")}}
			}
			expect := func() *alteredAccount.TokenMetaData {
				return &alteredAccount.TokenMetaData{Nonce: 513, Name: "Old", Creator: "6d616b65", Royalties: 125,
					Hash: []byte{0, 1}, Attributes: []byte("blue"), URIs: [][]byte{[]byte("a"), []byte("b"), []byte("a")}}
			}
			for _, sample := range []struct {
				name  string
				apply func(*esdt.MetaData)
				want  func(*alteredAccount.TokenMetaData)
			}{
				{"attributes", func(v *esdt.MetaData) { v.Attributes = []byte{0, 255, 2} }, func(v *alteredAccount.TokenMetaData) { v.Attributes = []byte{0, 255, 2} }},
				{"uri-append", func(v *esdt.MetaData) { v.URIs = append(v.URIs, []byte("c")) }, func(v *alteredAccount.TokenMetaData) { v.URIs = append(v.URIs, []byte("c")) }},
				{"uri-replace", func(v *esdt.MetaData) { v.URIs = [][]byte{[]byte("c"), []byte("a")} }, func(v *alteredAccount.TokenMetaData) { v.URIs = [][]byte{[]byte("c"), []byte("a")} }},
				{"creator", func(v *esdt.MetaData) { v.Creator = []byte("copy") }, func(v *alteredAccount.TokenMetaData) { v.Creator = "636f7079" }},
				{"royalty", func(v *esdt.MetaData) { v.Royalties = 500 }, func(v *alteredAccount.TokenMetaData) { v.Royalties = 500 }},
				{"name", func(v *esdt.MetaData) { v.Name = []byte("Café") }, func(v *alteredAccount.TokenMetaData) { v.Name = "Café" }},
				{"hash", func(v *esdt.MetaData) { v.Hash = []byte{2, 0, 1} }, func(v *alteredAccount.TokenMetaData) { v.Hash = []byte{2, 0, 1} }},
			} {
				t.Run(sample.name, func(t *testing.T) {
					old := before()
					rawBefore, err := old.Marshal()
					require.NoError(t, err)
					after := before()
					sample.apply(after)
					rawAfter, err := after.Marshal()
					require.NoError(t, err)
					wantNew := expect()
					sample.want(wantNew)
					require.Equal(t, expect(), provider.convertMetaData(old))
					got := provider.convertMetaData(after)
					require.Equal(t, wantNew, got)
					report := &alteredAccount.AccountTokenData{Nonce: 513, Identifier: "DISPLAY-abcdef", Balance: "1",
						Type: getTokenType(uint32(family.kind), 513), MetaData: got}
					require.Equal(t, family.label, report.Type)
					wire, err := report.Marshal()
					require.NoError(t, err)
					var decoded alteredAccount.AccountTokenData
					require.NoError(t, decoded.Unmarshal(wire))
					require.Equal(t, report, &decoded)
					afterDisplay, err := after.Marshal()
					require.NoError(t, err)
					require.Equal(t, rawAfter, afterDisplay)
					oldDisplay, err := old.Marshal()
					require.NoError(t, err)
					require.Equal(t, rawBefore, oldDisplay)
					t.Logf("ORDINARY_FIELD_PROJECTION %s %s %x", family.label, sample.name, sha256.Sum256(wire))
				})
			}
		})
	}
}
