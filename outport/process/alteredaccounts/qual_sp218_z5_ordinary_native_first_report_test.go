package alteredaccounts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This is a detached ordinary log-to-report comparison, not a transfer or
// transaction. The native currency entry precedes the standard-token entry.
func TestQualSP218Z5OrdinaryNativeFirstReport(t *testing.T) {
	processor := newTokensProcessor(&mock.ShardCoordinatorStub{})
	reports := make(map[string]*markedAlteredAccount)
	processor.processEvent(&transaction.Event{
		Identifier: []byte(core.BuiltInFunctionMultiESDTNFTTransfer),
		Address:    []byte("ordinary-sender"),
		Topics: [][]byte{
			[]byte(vmcommon.EGLDIdentifier), big.NewInt(0).Bytes(), []byte("3"),
			[]byte("FLOW-aa11bb"), big.NewInt(0).Bytes(), []byte("2"),
			[]byte("ordinary-receiver"),
		},
	}, reports)

	require.Equal(t, map[string]*markedAlteredAccount{
		"ordinary-sender": {tokens: map[string]*markedAlteredAccountToken{
			"FLOW-aa11bb": {identifier: "FLOW-aa11bb", nonce: 0},
		}},
		"ordinary-receiver": {balanceChanged: true, tokens: map[string]*markedAlteredAccountToken{
			"FLOW-aa11bb": {identifier: "FLOW-aa11bb", nonce: 0},
		}},
	}, reports)
}
