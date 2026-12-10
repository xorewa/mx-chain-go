package alteredaccounts

import (
	"encoding/json"
	"errors"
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

// Ordinary reporting comparator: the read returns an ordinary I/O error.
// No token mutation, protected manager, registration, or transaction is involved.
func TestQualSP234OrdinaryStorageReadParity(t *testing.T) {
	const tokenID = "DISPLAY-abcdef"
	for _, row := range []struct {
		name   string
		family core.ESDTType
		label  string
		nonce  uint64
	}{
		{"fungible", core.Fungible, "FungibleESDT", 0},
		{"nft", core.NonFungibleV2, "NonFungibleESDTv2", 513},
	} {
		t.Run(row.name, func(t *testing.T) {
			account := &state.UserAccountStub{}
			storageErr := errors.New("synthetic ordinary storage unavailable")
			var readErr error = storageErr
			calls := 0
			args := getMockArgs()
			args.EsdtDataStorageHandler = &testscommon.EsdtStorageHandlerStub{
				GetESDTNFTTokenOnDestinationCalled: func(got vmcommon.UserAccountHandler, key []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
					calls++
					require.Same(t, account, got)
					require.Equal(t, []byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+tokenID), key)
					require.Equal(t, row.nonce, nonce)
					if readErr != nil {
						return nil, false, readErr
					}
					return &esdt.ESDigitalToken{Type: uint32(row.family), Value: big.NewInt(7), Properties: []byte{0, 5}}, false, nil
				},
			}
			provider, err := NewAlteredAccountsProvider(args)
			require.NoError(t, err)
			existing := &alteredAccount.AccountTokenData{Identifier: "EXISTING-abcdef", Balance: "2"}
			entry := &alteredAccount.AlteredAccount{Address: "display", Tokens: []*alteredAccount.AccountTokenData{existing}}
			reports := map[string]*alteredAccount.AlteredAccount{"display": entry}
			marked := &markedAlteredAccountToken{identifier: tokenID, nonce: row.nonce}
			before, err := json.Marshal(reports)
			require.NoError(t, err)

			err = provider.addTokensDataForMarkedAccount("display", account, marked, reports, shared.AlteredAccountsOptions{})
			require.Same(t, storageErr, err)
			require.Equal(t, 1, calls)
			require.Same(t, entry, reports["display"])
			require.Len(t, entry.Tokens, 1)
			require.Same(t, existing, entry.Tokens[0])
			after, err := json.Marshal(reports)
			require.NoError(t, err)
			require.Equal(t, before, after)

			// Intact control through the same provider, account and report.
			readErr = nil
			require.NoError(t, provider.addTokensDataForMarkedAccount("display", account, marked, reports, shared.AlteredAccountsOptions{}))
			require.Equal(t, 2, calls)
			require.Len(t, entry.Tokens, 2)
			require.Same(t, existing, entry.Tokens[0])
			require.Equal(t, &alteredAccount.AccountTokenData{
				Identifier: tokenID, Nonce: row.nonce, Balance: "7", Properties: "0005", Type: row.label,
			}, entry.Tokens[1])
		})
	}
}
