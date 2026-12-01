package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are ordinary detached type labels. No token is enrolled, issued,
// mutated or submitted; the historical and current label policies are
// independent expected values from the standard native type representation.
func TestQualF3StdOrdinaryTypeLabelProfiles(t *testing.T) {
	for _, dynamic := range []bool{false, true} {
		flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
		nft := core.NonFungibleESDT
		if dynamic {
			flags.AddActiveFlags(common.DynamicESDTFlag)
			nft = core.NonFungibleESDTv2
		}
		e := &esdt{enableEpochsHandler: flags}
		for _, tc := range []struct {
			label, want string
			decimals    bool
		}{
			{"NFT", nft, false},
			{"SFT", core.SemiFungibleESDT, false},
			{"META", core.MetaESDT, true},
			{"FNG", core.FungibleESDT, true},
		} {
			withDecimals, typ, err := e.getTokenType([]byte(tc.label))
			require.NoError(t, err)
			require.Equal(t, tc.decimals, withDecimals)
			require.Equal(t, []byte(tc.want), typ)
		}
	}
}

// A presentation-layer balance is a detached snapshot, including amounts
// wider than uint64. Mutating the returned number cannot modify the ordinary
// account's stored balance or a subsequent read.
func TestQualF3StdOrdinaryDetachedBalanceSnapshots(t *testing.T) {
	for _, stored := range []*big.Int{
		new(big.Int),
		big.NewInt(19),
		new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 80), big.NewInt(27)),
	} {
		address := []byte("ordinary-balance-display")
		original := new(big.Int).Set(stored)
		calls := 0
		host := &vmContext{blockChainHook: &mock.BlockChainHookStub{
			GetUserAccountCalled: func(got []byte) (vmcommon.UserAccountHandler, error) {
				require.Equal(t, address, got)
				calls++
				return &stateMock.UserAccountStub{Balance: stored}, nil
			},
		}}
		first := host.getPersistedBalance(address)
		require.Equal(t, original, first)
		require.NotSame(t, stored, first)
		first.Add(first, big.NewInt(1))
		second := host.getPersistedBalance(address)
		require.Equal(t, original, second)
		require.Equal(t, original, stored)
		require.NotSame(t, first, second)
		require.Equal(t, 2, calls)
	}
}
