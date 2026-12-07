package alteredaccounts

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts/shared"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon"
	nodestate "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Reports ordinary, already-observed output records using native account
// objects. The pool is a detached fixture; no block, contract or payment runs.
func TestQualF2SP218OrdinaryNativeAccountOutput(t *testing.T) {
	args := getMockArgs()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	args.AddressConverter = converter

	sender, recipient, reward := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)
	contract := bytes.Repeat([]byte{0x44}, 32)
	copy(contract[:8], make([]byte, 8))
	require.True(t, core.IsSmartContractAddress(contract))

	existing := make(map[string]vmcommon.AccountHandler)
	want := make(map[string]*alteredAccount.AlteredAccount)
	for _, input := range []struct {
		address []byte
		balance int64
		nonce   uint64
		name    string
		sender  bool
	}{
		{sender, 19, 2, "sender", true},
		{recipient, 31, 3, "recipient", false},
		{reward, 43, 4, "reward", false},
		{contract, 57, 5, "contract", false},
	} {
		account, createErr := accounts.NewUserAccount(input.address, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
		require.NoError(t, createErr)
		require.NoError(t, account.AddToBalance(big.NewInt(input.balance)))
		account.IncreaseNonce(input.nonce)
		account.SetUserName([]byte(input.name))
		account.SetRootHash([]byte("local-root"))
		existing[string(input.address)] = account

		encoded, encodeErr := converter.Encode(input.address)
		require.NoError(t, encodeErr)
		want[encoded] = &alteredAccount.AlteredAccount{
			Address: encoded, Balance: big.NewInt(input.balance).String(), Nonce: input.nonce,
			AdditionalData: &alteredAccount.AdditionalAccountData{
				IsSender: input.sender, BalanceChanged: true, UserName: input.name,
				RootHash: []byte("local-root"), DeveloperRewards: "0",
			},
		}
	}
	reads := make(map[string]int)
	args.AccountsDB = &nodestate.AccountsStub{LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
		reads[string(address)]++
		require.Contains(t, existing, string(address))
		return existing[string(address)], nil
	}}
	provider, err := NewAlteredAccountsProvider(args)
	require.NoError(t, err)
	got, err := provider.ExtractAlteredAccountsFromPool(&outportcore.TransactionPool{
		SmartContractResults: map[string]*outportcore.SCRInfo{
			"ordinary-result": {SmartContractResult: &smartContractResult.SmartContractResult{
				SndAddr: sender, RcvAddr: recipient, Value: big.NewInt(1),
			}},
		},
		Rewards: map[string]*outportcore.RewardInfo{
			"ordinary-reward": {Reward: &rewardTx.RewardTx{RcvAddr: reward, Value: big.NewInt(1)}},
		},
		Logs: []*transaction.LogData{{Log: &transaction.Log{Events: []*transaction.Event{{
			Address: contract, Identifier: []byte(core.SCDeployIdentifier), Topics: [][]byte{contract},
		}}}}},
	}, shared.AlteredAccountsOptions{WithAdditionalOutportData: true})
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, map[string]int{string(sender): 1, string(recipient): 1, string(reward): 1, string(contract): 1}, reads)

	wire, err := (&outportcore.OutportBlock{AlteredAccounts: got}).Marshal()
	require.NoError(t, err)
	var decoded outportcore.OutportBlock
	require.NoError(t, decoded.Unmarshal(wire))
	require.Equal(t, want, decoded.AlteredAccounts)
}

// Missing ordinary source data is either a missing optional token report or a
// dependency error, not an invented zero token or partial account report.
func TestQualF2SP218OrdinaryReportSourceAvailability(t *testing.T) {
	address := []byte("addr")
	ordinaryPool := &outportcore.TransactionPool{Transactions: map[string]*outportcore.TxInfo{
		"ordinary": {Transaction: &transaction.Transaction{SndAddr: address, RcvAddr: address, Value: big.NewInt(1)}},
	}, Logs: []*transaction.LogData{{Log: &transaction.Log{Events: []*transaction.Event{{
		Address: address, Identifier: []byte(core.BuiltInFunctionESDTTransfer),
		Topics: [][]byte{[]byte("ITEM-abcdef"), big.NewInt(0).Bytes(), big.NewInt(1).Bytes(), address},
	}}}}}}
	account, err := accounts.NewUserAccount(address, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NoError(t, account.AddToBalance(big.NewInt(12)))

	t.Run("optional ordinary token not present", func(t *testing.T) {
		args := getMockArgs()
		args.AddressConverter = testscommon.NewPubkeyConverterMock(4)
		args.AccountsDB = &nodestate.AccountsStub{LoadAccountCalled: func(got []byte) (vmcommon.AccountHandler, error) {
			require.Equal(t, address, got)
			return account, nil
		}}
		reads := 0
		args.EsdtDataStorageHandler = &testscommon.EsdtStorageHandlerStub{GetESDTNFTTokenOnDestinationCalled: func(got vmcommon.UserAccountHandler, _ []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
			require.Same(t, account, got)
			require.Zero(t, nonce)
			reads++
			return nil, false, nil
		}}
		provider, createErr := NewAlteredAccountsProvider(args)
		require.NoError(t, createErr)
		got, outputErr := provider.ExtractAlteredAccountsFromPool(ordinaryPool, shared.AlteredAccountsOptions{})
		require.NoError(t, outputErr)
		require.Equal(t, 1, reads)
		require.Equal(t, map[string]*alteredAccount.AlteredAccount{
			"61646472": {Address: "61646472", Balance: "12"},
		}, got)
	})

	t.Run("account source unavailable", func(t *testing.T) {
		sourceErr := errors.New("ordinary account read unavailable")
		args := getMockArgs()
		args.AddressConverter = testscommon.NewPubkeyConverterMock(4)
		args.AccountsDB = &nodestate.AccountsStub{LoadAccountCalled: func(got []byte) (vmcommon.AccountHandler, error) {
			require.Equal(t, address, got)
			return nil, sourceErr
		}}
		provider, createErr := NewAlteredAccountsProvider(args)
		require.NoError(t, createErr)
		got, outputErr := provider.ExtractAlteredAccountsFromPool(ordinaryPool, shared.AlteredAccountsOptions{})
		require.ErrorIs(t, outputErr, sourceErr)
		require.Nil(t, got)
	})

	t.Run("ordinary token source unavailable", func(t *testing.T) {
		sourceErr := errors.New("ordinary token read unavailable")
		args := getMockArgs()
		args.AddressConverter = testscommon.NewPubkeyConverterMock(4)
		args.AccountsDB = &nodestate.AccountsStub{LoadAccountCalled: func(got []byte) (vmcommon.AccountHandler, error) {
			require.Equal(t, address, got)
			return account, nil
		}}
		args.EsdtDataStorageHandler = &testscommon.EsdtStorageHandlerStub{GetESDTNFTTokenOnDestinationCalled: func(got vmcommon.UserAccountHandler, _ []byte, nonce uint64) (*esdt.ESDigitalToken, bool, error) {
			require.Same(t, account, got)
			require.Zero(t, nonce)
			return nil, false, sourceErr
		}}
		provider, createErr := NewAlteredAccountsProvider(args)
		require.NoError(t, createErr)
		got, outputErr := provider.ExtractAlteredAccountsFromPool(ordinaryPool, shared.AlteredAccountsOptions{})
		require.ErrorIs(t, outputErr, sourceErr)
		require.Nil(t, got)
	})
}
