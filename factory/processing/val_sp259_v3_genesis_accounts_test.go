package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	outportStub "github.com/multiversx/mx-chain-go/testscommon/outport"
	"github.com/stretchr/testify/require"
)

type valSP259OutportRecorder struct {
	*outportStub.OutportStub
	accounts []*outport.Accounts
}

func (r *valSP259OutportRecorder) SaveAccounts(accounts *outport.Accounts) {
	r.accounts = append(r.accounts, accounts)
}

// Independent validator test (SP2-59 V-3, not producer work). Synthetic
// fixtures only. D1 skips the genesis rerun at :677 but leaves
// indexAndReturnGenesisAccounts (:684) in Create. With an outport driver, that
// call sends the accounts of the adapter's current root. At Create time of a
// restart the adapter is at the empty root (the fresh-original check at
// drwaNetworkIdentityStartup.go:161-168 relies on the same fact), so D1 would
// send different genesis accounts than the original start sent.
func TestValSP259V3GenesisAccountsOutportUnderD1(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	send := func(accounts state.AccountsAdapter) *outport.Accounts {
		pcf, _, _ := qualR31C1NativeHistoryFactoryOnAccounts(t, 1, accounts.(*state.AccountsDB))
		pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return accounts }}
		core := pcf.coreData.(*factoryMock.CoreComponentsMock)
		core.AddrPubKeyConv = testscommon.NewPubkeyConverterMock(32)
		if core.NodesConfig == nil {
			core.NodesConfig = &genesisMocks.NodesSetupStub{}
		}
		recorder := &valSP259OutportRecorder{OutportStub: &outportStub.OutportStub{HasDriversCalled: func() bool { return true }}}
		pcf.statusComponents = &mainFactoryMocks.StatusComponentsStub{Outport: recorder}
		_, err := pcf.indexAndReturnGenesisAccounts()
		require.NoError(t, err)
		require.Len(t, recorder.accounts, 1)
		return recorder.accounts[0]
	}

	original := nativeHistoryTestAccounts(t, m, h)
	t.Cleanup(func() { require.NoError(t, original.Close()) })
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	qualSP225PopulateGenesisStore(t, original, records, retainedBytes, newRecordsPerEpoch)
	root, err := original.RootHash()
	require.NoError(t, err)
	require.False(t, common.IsEmptyTrie(root))
	atGenesis := send(original)
	require.NotEmpty(t, atGenesis.AlteredAccounts, "the original start indexes the genesis accounts")

	restart := nativeHistoryTestAccounts(t, m, h)
	t.Cleanup(func() { require.NoError(t, restart.Close()) })
	empty, err := restart.RootHash()
	require.NoError(t, err)
	require.True(t, common.IsEmptyTrie(empty), "Create-time adapter of a restart, before storage bootstrap")
	underD1 := send(restart)
	require.Empty(t, underD1.AlteredAccounts)
	require.NotEqual(t, len(atGenesis.AlteredAccounts), len(underD1.AlteredAccounts),
		"leaving :684 in place under D1 sends different genesis accounts than the original start")
}
