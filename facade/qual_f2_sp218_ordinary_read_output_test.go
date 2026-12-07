package facade

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/facade/mock"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/stretchr/testify/require"
)

// Native account records are detached ordinary local fixtures. The node
// interface is a read-only fixture adapter; the facade itself is genuine.
// No live state, keys, proof, selection, VM, account or chain operation runs.
func TestQualF2SP218OrdinaryFacadeNativeAccountDisplay(t *testing.T) {
	account := func(address, user string, balance int64, nonce uint64) api.AccountResponse {
		t.Helper()
		native, err := accounts.NewUserAccount([]byte(address), &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
		require.NoError(t, err)
		require.NoError(t, native.AddToBalance(big.NewInt(balance)))
		native.IncreaseNonce(nonce)
		native.SetUserName([]byte(user))
		native.SetCodeHash([]byte("local display hash " + user))
		return api.AccountResponse{
			Address: address, Username: string(native.GetUserName()),
			Balance: native.GetBalance().String(), Nonce: native.GetNonce(),
			CodeHash: native.GetCodeHash(), DeveloperReward: native.GetDeveloperReward().String(),
		}
	}
	source := map[string]api.AccountResponse{
		"ordinary-one": account("ordinary-one", "reader", 71, 4),
		"ordinary-two": account("ordinary-two", "viewer", 83, 5),
	}
	blockInfo := api.BlockInfo{Nonce: 9, Hash: "00ab", RootHash: "010203"}
	codes := map[string][]byte{
		string(source["ordinary-one"].CodeHash): {0, 0xab, 7},
		string(source["ordinary-two"].CodeHash): {4, 0, 0xff},
	}
	readCalls := make([]string, 0)
	codeCalls := make([]string, 0)
	ordinaryUnavailable := errors.New("ordinary account source unavailable")
	failSecond := false
	nf := &nodeFacade{
		wsAntifloodConfig: config.WebServerAntifloodConfig{GetAddressesBulkMaxSize: 2},
		node: &mock.NodeStub{
			GetAccountCalled: func(address string, options api.AccountQueryOptions) (api.AccountResponse, api.BlockInfo, error) {
				require.False(t, options.WithKeys)
				readCalls = append(readCalls, address)
				require.Contains(t, source, address)
				if failSecond && address == "ordinary-two" {
					return api.AccountResponse{}, api.BlockInfo{}, ordinaryUnavailable
				}
				return source[address], blockInfo, nil
			},
			GetCodeCalled: func(hash []byte, options api.AccountQueryOptions) ([]byte, api.BlockInfo) {
				require.False(t, options.WithKeys)
				require.Contains(t, codes, string(hash))
				codeCalls = append(codeCalls, string(hash))
				return codes[string(hash)], blockInfo
			},
		},
	}

	single, info, err := nf.GetAccount(context.Background(), "ordinary-one", api.AccountQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, blockInfo, info)
	require.Equal(t, "71", single.Balance)
	require.Equal(t, uint64(4), single.Nonce)
	require.Equal(t, "00ab07", single.Code)
	require.Equal(t, "reader", single.Username)
	require.Equal(t, []string{"ordinary-one"}, readCalls)
	require.Equal(t, []string{string(source["ordinary-one"].CodeHash)}, codeCalls)

	readCalls, codeCalls = nil, nil
	wantOne, wantTwo := source["ordinary-one"], source["ordinary-two"]
	wantOne.Code, wantTwo.Code = "00ab07", "0400ff"
	got, info, err := nf.GetAccounts([]string{"ordinary-one", "ordinary-two"}, api.AccountQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, blockInfo, info)
	require.Equal(t, map[string]*api.AccountResponse{"ordinary-one": &wantOne, "ordinary-two": &wantTwo}, got)
	require.Equal(t, []string{"ordinary-one", "ordinary-two"}, readCalls)
	require.Equal(t, []string{string(wantOne.CodeHash), string(wantTwo.CodeHash)}, codeCalls)

	// A benign unavailable second source does not return a partial bulk report.
	readCalls, codeCalls = nil, nil
	failSecond = true
	got, info, err = nf.GetAccounts([]string{"ordinary-one", "ordinary-two"}, api.AccountQueryOptions{})
	require.ErrorIs(t, err, ordinaryUnavailable)
	require.Nil(t, got)
	require.Empty(t, info)
	require.Equal(t, []string{"ordinary-one", "ordinary-two"}, readCalls)
	require.Equal(t, []string{string(wantOne.CodeHash)}, codeCalls)
}

// Verify ordinary token presentation through an existing configured finite
// local context; the adapter returns only an inert existing token DTO.
func TestQualF2SP218OrdinaryFacadeTokenSourceAvailability(t *testing.T) {
	token := &esdt.ESDigitalToken{Value: big.NewInt(29), TokenMetaData: &esdt.MetaData{Name: []byte("ordinary display"), Nonce: 7}}
	info := api.BlockInfo{Nonce: 8, Hash: "0102", RootHash: "0003"}
	sourceErr := errors.New("ordinary token source unavailable")
	want := map[string]*esdt.ESDigitalToken{"SAMPLE-abcdef": token}
	var observed context.Context
	unavailable := false
	var requestedAt time.Time
	const timeout = 30 * time.Second
	nf := &nodeFacade{
		wsAntifloodConfig: config.WebServerAntifloodConfig{WebServerAntifloodEnabled: true, TrieOperationsDeadlineMilliseconds: uint32(timeout / time.Millisecond)},
		node: &mock.NodeStub{
			GetAllESDTTokensCalled: func(address string, options api.AccountQueryOptions, ctx context.Context) (map[string]*esdt.ESDigitalToken, api.BlockInfo, error) {
				require.Equal(t, "ordinary-reader", address)
				require.False(t, options.WithKeys)
				deadline, ok := ctx.Deadline()
				require.True(t, ok)
				require.False(t, deadline.Before(requestedAt.Add(timeout)))
				require.False(t, deadline.After(time.Now().Add(timeout)))
				observed = ctx
				if unavailable {
					return nil, api.BlockInfo{}, sourceErr
				}
				return want, info, nil
			},
		},
	}

	requestedAt = time.Now()
	got, block, err := nf.GetAllESDTTokens(context.Background(), "ordinary-reader", api.AccountQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, info, block)
	require.ErrorIs(t, observed.Err(), context.Canceled)

	unavailable = true
	requestedAt = time.Now()
	got, block, err = nf.GetAllESDTTokens(context.Background(), "ordinary-reader", api.AccountQueryOptions{})
	require.ErrorIs(t, err, sourceErr)
	require.Nil(t, got)
	require.Empty(t, block)
	require.ErrorIs(t, observed.Err(), context.Canceled)
}
