package node_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
)

func TestQualSP218Z6OrdinaryNFTCreatorDisplay(t *testing.T) {
	t.Parallel()

	// This is a detached, read-only DTO fixture, not issuance or execution.
	account := createAcc(testscommon.TestPubKeyAlice)
	const nonce = uint64(100)
	metadata := &esdt.MetaData{
		Nonce:      nonce,
		Name:       []byte("ordinary display"),
		Creator:    bytes.Clone(testscommon.TestPubKeyBob),
		Royalties:  100,
		Hash:       []byte("display hash"),
		URIs:       [][]byte{[]byte("https://example.invalid/metadata")},
		Attributes: []byte("label"),
	}
	fixture := &esdt.ESDigitalToken{Value: big.NewInt(10), TokenMetaData: metadata}
	calls := 0
	storage := &testscommon.EsdtStorageHandlerStub{
		GetESDTNFTTokenOnDestinationWithCustomSystemAccountCalled: func(_ vmcommon.UserAccountHandler, _ []byte, _ uint64, _ vmcommon.UserAccountHandler) (*esdt.ESDigitalToken, bool, error) {
			calls++
			return fixture, false, nil
		},
	}
	accountsDB := &stateMock.AccountsStub{
		GetAccountWithBlockInfoCalled: func(_ []byte, _ common.RootHashHolder) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return account, nil, nil
		},
		RecreateTrieCalled: func(_ common.RootHashHolder) error { return nil },
	}
	stateComponents := getDefaultStateComponents()
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{
		FinalStateAccountsWrapper:      accountsDB,
		CurrentStateAccountsWrapper:    accountsDB,
		HistoricalStateAccountsWrapper: accountsDB,
	})
	require.NoError(t, err)
	stateComponents.AccountsRepo = repo
	n, err := node.NewNode(
		node.WithDataComponents(getDefaultDataComponents()),
		node.WithCoreComponents(getDefaultCoreComponents()),
		node.WithStateComponents(stateComponents),
		node.WithESDTNFTStorageHandler(storage),
	)
	require.NoError(t, err)

	got, _, err := n.GetESDTData(testscommon.TestAddressAlice, "newToken", nonce, api.AccountQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Equal(t, big.NewInt(10), got.Value)
	require.NotNil(t, got.TokenMetaData)
	require.Equal(t, nonce, got.TokenMetaData.Nonce)
	require.Equal(t, []byte(testscommon.TestAddressBob), got.TokenMetaData.Creator)
	require.Equal(t, []byte("ordinary display"), got.TokenMetaData.Name)
	require.Equal(t, uint32(100), got.TokenMetaData.Royalties)
	require.Equal(t, []byte("display hash"), got.TokenMetaData.Hash)
	require.Equal(t, [][]byte{[]byte("https://example.invalid/metadata")}, got.TokenMetaData.URIs)
	require.Equal(t, []byte("label"), got.TokenMetaData.Attributes)
	// The shared address display owner must use the actual result of the native
	// reader, not the unconverted creator in its initial storage DTO.
	display, present := esdtmetadata.ReadDisplay(got.TokenMetaData)
	require.True(t, present)
	require.Equal(t, esdtmetadata.Display{
		Name: "ordinary display", Nonce: nonce, Creator: testscommon.TestAddressBob,
		Royalties: "100", Hash: []byte("display hash"), Attributes: []byte("label"),
		URIs: [][]byte{[]byte("https://example.invalid/metadata")},
	}, display)

}
