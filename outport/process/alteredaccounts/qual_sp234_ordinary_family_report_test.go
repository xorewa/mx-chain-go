package alteredaccounts

import (
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts/shared"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// An ordinary readback into the existing outport DTO: no token creation,
// transaction, writer, authorization or manager dispatch occurs.
func TestQualSP234OrdinaryFamilyReport(t *testing.T) {
	account := &state.UserAccountStub{}
	const tokenID = "DISPLAY-abcdef"
	for _, row := range []struct {
		name   string
		family core.ESDTType
		label  string
		nonce  uint64
	}{{"fungible", core.Fungible, "FungibleESDT", 0},
		{"legacy-nft", core.NonFungible, "", 513},
		{"nft-v2", core.NonFungibleV2, "NonFungibleESDTv2", 513},
		{"sft", core.SemiFungible, "SemiFungibleESDT", 513},
		{"meta", core.MetaFungible, "MetaESDT", 513},
		{"dynamic-nft", core.DynamicNFT, "DynamicNonFungibleESDT", 513},
		{"dynamic-sft", core.DynamicSFT, "DynamicSemiFungibleESDT", 513},
		{"dynamic-meta", core.DynamicMeta, "DynamicMetaESDT", 513}} {
		t.Run(row.name, func(t *testing.T) {
			args := getMockArgs()
			calls := 0
			args.EsdtDataStorageHandler = &testscommon.EsdtStorageHandlerStub{
				GetESDTNFTTokenOnDestinationCalled: func(got vmcommon.UserAccountHandler, key []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
					calls++
					require.Same(t, account, got)
					require.Equal(t, []byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+tokenID), key)
					require.Equal(t, row.nonce, nonce)
					return &esdt.ESDigitalToken{Type: uint32(row.family), Value: big.NewInt(1), Properties: []byte{0, 5}}, false, nil
				},
			}
			provider, err := NewAlteredAccountsProvider(args)
			require.NoError(t, err)
			reports := map[string]*alteredAccount.AlteredAccount{"display": {Address: "display"}}
			require.NoError(t, provider.addTokensDataForMarkedAccount("display", account,
				&markedAlteredAccountToken{identifier: tokenID, nonce: row.nonce}, reports, shared.AlteredAccountsOptions{}))
			require.Equal(t, 1, calls)
			require.Len(t, reports["display"].Tokens, 1)
			want := &alteredAccount.AccountTokenData{Identifier: tokenID, Nonce: row.nonce, Balance: "1", Properties: "0005", Type: row.label}
			require.Equal(t, want, reports["display"].Tokens[0])
			wire, err := reports["display"].Tokens[0].Marshal()
			require.NoError(t, err)
			var readback alteredAccount.AccountTokenData
			require.NoError(t, readback.Unmarshal(wire))
			require.Equal(t, want, &readback)
			t.Logf("ORDINARY_FAMILY_REPORT %s %x", row.name, sha256.Sum256(wire))
		})
	}
}
