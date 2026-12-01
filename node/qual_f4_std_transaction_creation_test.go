package node_test

import (
	"bytes"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/node/external"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Ordinary token transfer construction retains the original token data,
// gas, addresses and nonce, and computes the hash of the returned transaction.
func TestQualF4StdOrdinaryTokenTransactionCreation(t *testing.T) {
	components := getDefaultCoreComponents()
	components.IntMarsh = &marshal.GogoProtoMarshalizer{}
	components.Hash = sha256.NewSha256()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	components.AddrPubKeyConv = converter
	state := getDefaultStateComponents()
	state.AccountsAPI = &stateMock.AccountsStub{}
	n, err := node.NewNode(node.WithCoreComponents(components), node.WithStateComponents(state), node.WithAddressSignatureSize(64))
	require.NoError(t, err)
	from, to := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sender, err := converter.Encode(from)
	require.NoError(t, err)
	receiver, err := converter.Encode(to)
	require.NoError(t, err)
	base := getDefaultTransactionArgs()
	base.Sender, base.Receiver = sender, receiver
	base.Nonce = 12
	base.Value = "0"
	base.DataField = []byte("ESDTTransfer@53414d504c452d616263646566@07")
	base.GasPrice = 1000000000
	base.GasLimit = 300000
	tx, hash, err := n.CreateTransaction(base)
	require.NoError(t, err)
	require.Equal(t, from, tx.SndAddr)
	require.Equal(t, to, tx.RcvAddr)
	require.Equal(t, uint64(12), tx.Nonce)
	require.Equal(t, big.NewInt(0), tx.Value)
	require.Equal(t, base.DataField, tx.Data)
	require.Equal(t, base.GasPrice, tx.GasPrice)
	require.Equal(t, base.GasLimit, tx.GasLimit)
	expected, err := core.CalculateHash(components.IntMarsh, components.Hash, tx)
	require.NoError(t, err)
	require.Equal(t, expected, hash)
	require.Len(t, hash, 32)
	other := *base
	other.Nonce++
	_, differentHash, err := n.CreateTransaction(&other)
	require.NoError(t, err)
	require.NotEqual(t, hash, differentHash)

	// These are ordinary construction errors, not execution or network tests.
	for _, tc := range []struct {
		name    string
		change  func(*external.ArgsCreateTransaction)
		message string
	}{
		{"missing-chain", func(a *external.ArgsCreateTransaction) { a.ChainID = "" }, node.ErrInvalidChainIDInTransaction.Error()},
		{"version", func(a *external.ArgsCreateTransaction) { a.Version = 0 }, node.ErrInvalidTransactionVersion.Error()},
		{"receiver-format", func(a *external.ArgsCreateTransaction) { a.Receiver = "not-an-address" }, "could not create receiver address"},
		{"sender-format", func(a *external.ArgsCreateTransaction) { a.Sender = "not-an-address" }, "could not create sender address"},
		{"receiver-name", func(a *external.ArgsCreateTransaction) {
			a.ReceiverUsername = bytes.Repeat([]byte{'x'}, core.MaxUserNameLength+1)
		}, node.ErrInvalidReceiverUsernameLength.Error()},
		{"sender-name", func(a *external.ArgsCreateTransaction) {
			a.SenderUsername = bytes.Repeat([]byte{'x'}, core.MaxUserNameLength+1)
		}, node.ErrInvalidSenderUsernameLength.Error()},
		{"value-format", func(a *external.ArgsCreateTransaction) { a.Value = "x" }, node.ErrInvalidValue.Error()},
		{"value-size", func(a *external.ArgsCreateTransaction) {
			a.Value = strings.Repeat("9", len(components.EconomicsData().GenesisTotalSupply().String())+2)
		}, node.ErrTransactionValueLengthTooBig.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := *base
			tc.change(&input)
			created, digest, err := n.CreateTransaction(&input)
			require.ErrorContains(t, err, tc.message)
			require.Nil(t, created)
			require.Nil(t, digest)
		})
	}
}
