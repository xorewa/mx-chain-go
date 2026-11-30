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

// Both views consume the same ordinary detached report data. The shard
// coordinator is an in-memory display fixture; no chain or transfer runs.
func TestQualSP218Z5OrdinaryPartitionedReport(t *testing.T) {
	for _, tc := range []struct {
		name string
		self uint32
		want map[string]*markedAlteredAccount
	}{
		{"sender view", 0, map[string]*markedAlteredAccount{
			"ordinary-sender": {tokens: map[string]*markedAlteredAccountToken{
				"FLOW-aa11bb": {identifier: "FLOW-aa11bb", nonce: 0},
			}},
		}},
		{"receiver view", 1, map[string]*markedAlteredAccount{
			"ordinary-receiver": {balanceChanged: true, tokens: map[string]*markedAlteredAccountToken{
				"FLOW-aa11bb": {identifier: "FLOW-aa11bb", nonce: 0},
			}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			processor := newTokensProcessor(&mock.ShardCoordinatorStub{
				SelfIdCalled: func() uint32 { return tc.self },
				ComputeIdCalled: func(address []byte) uint32 {
					if string(address) == "ordinary-sender" {
						return 0
					}
					require.Equal(t, "ordinary-receiver", string(address))
					return 1
				},
			})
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
			require.Equal(t, tc.want, reports)
		})
	}
}
