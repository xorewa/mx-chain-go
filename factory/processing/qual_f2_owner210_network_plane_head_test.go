package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualF2Owner210ClassifiedNativeStoreInstallation(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	proposal := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, proposal.Close()) })
	node.pcf.state = &factoryMock.StateComponentsHolderStub{
		AccountsAdapterCalled:         func() state.AccountsAdapter { return node.store },
		AccountsAdapterProposalCalled: func() state.AccountsAdapter { return proposal },
	}
	require.NoError(t, node.pcf.installDRWANetworkPlaneHead())
	for _, db := range []*state.AccountsDB{node.store, proposal} {
		before, err := db.RootHash()
		require.NoError(t, err)
		journal := db.JournalLen()
		account, err := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(common.DRWANetworkPlaneHeadKey), nil))
		require.ErrorIs(t, db.SaveAccount(account), state.ErrDRWANetworkPlaneHead)
		after, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, journal, db.JournalLen())
	}
}

func TestQualF2Owner210ClassifiedFactoryMissingStores(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	node.pcf.state = nil
	require.ErrorIs(t, node.pcf.installDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	node.pcf.state = &factoryMock.StateComponentsHolderStub{}
	require.ErrorIs(t, node.pcf.installDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	node.pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return node.store }}
	require.ErrorIs(t, node.pcf.installDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	node.pcf.drwaConfigurationCandidate = nil
	require.NoError(t, node.pcf.installDRWANetworkPlaneHead())
}

func TestQualF2Owner210FactoryOrdinaryScopeAndUncommittedState(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	proposal := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, proposal.Close()) })
	original := node.pcf.drwaConfigurationCandidate
	unclassified, _, _ := qualS1OverlayCandidate(t, 12)
	node.pcf.drwaConfigurationCandidate = unclassified
	node.pcf.state = nil
	require.NoError(t, node.pcf.installDRWANetworkPlaneHead())
	require.ErrorIs(t, node.store.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	node.pcf.drwaConfigurationCandidate = original
	node.pcf.state = &factoryMock.StateComponentsHolderStub{
		AccountsAdapterCalled:         func() state.AccountsAdapter { return node.store },
		AccountsAdapterProposalCalled: func() state.AccountsAdapter { return proposal },
	}
	account, err := node.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary fixture"), []byte("data")))
	require.NoError(t, node.store.SaveAccount(account))
	require.ErrorIs(t, node.pcf.installDRWANetworkPlaneHead(), state.ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, proposal.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
}
