package node_test

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
)

// The existing ordinary account reader preserves two independently displayed
// items for each nonce-based family. The inputs are detached public metadata;
// no transaction, issuance, policy or live account state is involved.
func TestQualSP235Z6OrdinaryNonceMetadataReadback(t *testing.T) {
	account := createAcc(testscommon.TestPubKeyAlice)
	families := []struct {
		id   string
		kind core.ESDTType
		unit bool
	}{
		{"NFTV-000001", core.NonFungibleV2, true},
		{"DNFT-000002", core.DynamicNFT, true},
		{"SEMI-000003", core.SemiFungible, false},
		{"META-000004", core.MetaFungible, false},
		{"DSFT-000005", core.DynamicSFT, false},
		{"DMET-000006", core.DynamicMeta, false},
	}
	type coordinate struct {
		key   string
		nonce uint64
	}
	type expectedItem struct {
		id, displayID, quantity, name, attribute string
		kind                                     core.ESDTType
		nonce                                    uint64
	}
	var expected []expectedItem
	var leaves []core.KeyValueHolder
	encoded := make(map[coordinate][]byte)
	prefix := core.ProtectedKeyPrefix + core.ESDTKeyIdentifier
	for _, family := range families {
		for _, item := range []struct {
			nonce    uint64
			display  string
			quantity string
		}{
			{3, "03", "125"},
			{513, "0201", "18446744073709551618"},
		} {
			quantity := item.quantity
			if family.unit {
				quantity = "1"
			}
			value, ok := new(big.Int).SetString(quantity, 10)
			require.True(t, ok)
			name := family.id + " item " + item.display
			attribute := "display-" + item.display
			record := &esdt.ESDigitalToken{
				Type:  uint32(family.kind),
				Value: value,
				TokenMetaData: &esdt.MetaData{
					Nonce:      item.nonce,
					Name:       []byte(name),
					Creator:    bytes.Clone(testscommon.TestPubKeyAlice),
					Attributes: []byte(attribute),
				},
			}
			raw, err := getMarshalizer().Marshal(record)
			require.NoError(t, err)
			key := prefix + family.id
			encoded[coordinate{key: key, nonce: item.nonce}] = raw
			storageKey := append([]byte(key), new(big.Int).SetUint64(item.nonce).Bytes()...)
			leaves = append(leaves, keyValStorage.NewKeyValStorage(storageKey, raw))
			expected = append(expected, expectedItem{family.id, family.id + "-" + item.display, quantity, name, attribute, family.kind, item.nonce})
		}
	}
	account.SetDataTrie(&trieMock.TrieStub{
		GetAllLeavesOnChannelCalled: func(channels *common.TrieIteratorChannels, _ context.Context, _ []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
			go func() {
				for _, leaf := range leaves {
					channels.LeavesChan <- leaf
				}
				close(channels.LeavesChan)
				channels.ErrChan.Close()
			}()
			return nil
		},
		RootCalled: func() ([]byte, error) { return nil, nil },
	})
	storage := &testscommon.EsdtStorageHandlerStub{
		GetESDTNFTTokenOnDestinationWithCustomSystemAccountCalled: func(_ vmcommon.UserAccountHandler, key []byte, nonce uint64, _ vmcommon.UserAccountHandler) (*esdt.ESDigitalToken, bool, error) {
			raw, ok := encoded[coordinate{key: string(key), nonce: nonce}]
			if !ok {
				return nil, false, fmt.Errorf("unexpected ordinary display lookup")
			}
			// Decode afresh because both display consumers convert the creator.
			record := &esdt.ESDigitalToken{}
			err := getMarshalizer().Unmarshal(record, raw)
			return record, false, err
		},
	}
	accountsDB := &stateMock.AccountsStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ common.RootHashHolder) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, nil, nil
		},
	}
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		FinalStateAccountsWrapper:      accountsDB,
		CurrentStateAccountsWrapper:    accountsDB,
		HistoricalStateAccountsWrapper: accountsDB,
	})
	require.NoError(t, err)
	stateComponents := getDefaultStateComponents()
	stateComponents.AccountsRepo = repo
	n, err := node.NewNode(
		node.WithCoreComponents(getDefaultCoreComponents()),
		node.WithDataComponents(getDefaultDataComponents()),
		node.WithStateComponents(stateComponents),
		node.WithESDTNFTStorageHandler(storage),
	)
	require.NoError(t, err)
	all, _, err := n.GetAllESDTTokens(testscommon.TestAddressAlice, api.AccountQueryOptions{}, context.Background())
	require.NoError(t, err)
	require.Len(t, all, len(expected))
	for _, item := range expected {
		t.Run(item.displayID, func(t *testing.T) {
			listed, ok := all[item.displayID]
			require.True(t, ok)
			require.Equal(t, uint32(item.kind), listed.Type)
			require.Equal(t, item.quantity, listed.Value.String())
			require.NotNil(t, listed.TokenMetaData)
			require.Equal(t, item.nonce, listed.TokenMetaData.Nonce)
			require.Equal(t, item.name, string(listed.TokenMetaData.Name))
			require.Equal(t, item.attribute, string(listed.TokenMetaData.Attributes))
			require.Equal(t, testscommon.TestAddressAlice, string(listed.TokenMetaData.Creator))
			detail, _, err := n.GetESDTData(testscommon.TestAddressAlice, item.id, item.nonce, api.AccountQueryOptions{})
			require.NoError(t, err)
			require.Equal(t, listed, detail)
		})
	}
}
