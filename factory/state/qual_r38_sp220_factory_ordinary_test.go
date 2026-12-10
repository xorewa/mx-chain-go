package state_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	mainFactory "github.com/multiversx/mx-chain-go/factory"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
)

// SP2-20: the actual state factory and account creators over independent
// native memory stores. Block coordinates are local readback labels only.
func r38SP220StateFactory(t *testing.T, configure func(*stateComp.StateComponentsFactoryArgs)) (mainFactory.StateComponentsHandler, *testscommon.ChainHandlerStub) {
	t.Helper()
	args := componentsMock.GetStateFactoryArgs(componentsMock.GetCoreComponents(), componentsMock.GetStatusCoreComponents())
	users, peers := integrationtests.CreateMemUnit(), integrationtests.CreateMemUnit()
	args.StorageService = &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		switch unit {
		case dataRetriever.UserAccountsUnit:
			return users, nil
		case dataRetriever.PeerAccountsUnit:
			return peers, nil
		default:
			return nil, fmt.Errorf("unexpected fixture unit %d", unit)
		}
	}}
	args.Config.StateTriesConfig.SnapshotsEnabled = false
	args.Config.StateTriesConfig.AccountsStatePruningEnabled = false
	args.Config.StateTriesConfig.PeerStatePruningEnabled = false
	chain := &testscommon.ChainHandlerStub{}
	args.ChainHandler = chain
	if configure != nil {
		configure(&args)
	}
	factory, err := stateComp.NewStateComponentsFactory(args)
	require.NoError(t, err)
	managed, err := stateComp.NewManagedStateComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	return managed, chain
}

type r38SP220OrdinaryObservation struct {
	UserRoot, PeerRoot        []byte
	AccountRecords, DataRoots [][]byte
	PeerRecord                []byte
}

// Ordinary EOA and SC account data, peer state, and current/final/historical
// readbacks through the actual creators. No DRWA data or authority is supplied.
func r38SP220ObserveOrdinary(t *testing.T, f mainFactory.StateComponentsHandler, chain *testscommon.ChainHandlerStub, proposal bool) r38SP220OrdinaryObservation {
	t.Helper()
	writer := f.AccountsAdapter()
	if proposal {
		writer = f.AccountsAdapterProposal()
	}
	eoa := bytes.Repeat([]byte{0x61}, 32)
	sc := bytes.Repeat([]byte{0x62}, 32)
	clear(sc[:8])
	require.False(t, core.IsSmartContractAddress(eoa))
	require.True(t, core.IsSmartContractAddress(sc))
	addresses := [][]byte{eoa, sc}
	key := []byte("ordinary/notebook")
	code := []byte("ordinary stored code")
	for i, address := range addresses {
		a, err := writer.LoadAccount(address)
		require.NoError(t, err)
		u := a.(state.UserAccountHandler)
		u.IncreaseNonce(uint64(i + 1))
		require.NoError(t, u.AddToBalance(big.NewInt(int64(11+i))))
		require.NoError(t, u.SaveKeyValue(key, []byte{byte(i + 1)}))
		if i == 1 {
			u.SetCode(code)
		}
		require.NoError(t, writer.SaveAccount(u))
	}
	root, err := writer.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, root)
	require.Zero(t, writer.JournalLen())
	chain.GetLastExecutedBlockHeaderCalled = func() data.HeaderHandler { return &block.Header{Nonce: 1} }
	chain.GetCurrentBlockHeaderHashCalled = func() []byte { return []byte("fixture-block") }
	chain.GetCurrentBlockRootHashCalled = func() []byte { return bytes.Clone(root) }
	chain.GetFinalBlockInfoCalled = func() (uint64, []byte, []byte) { return 1, []byte("fixture-block"), bytes.Clone(root) }

	observation := r38SP220OrdinaryObservation{UserRoot: bytes.Clone(root)}
	tr, err := writer.GetTrie(root)
	require.NoError(t, err)
	for i, address := range addresses {
		record, _, err := tr.Get(address)
		require.NoError(t, err)
		require.NotEmpty(t, record)
		observation.AccountRecords = append(observation.AccountRecords, bytes.Clone(record))
		for _, opts := range []api.AccountQueryOptions{{}, {OnFinalBlock: true}, {BlockRootHash: root}} {
			found, info, err := f.AccountsRepository().GetAccountWithBlockInfo(address, opts)
			require.NoError(t, err)
			require.Equal(t, root, info.GetRootHash())
			u := found.(state.UserAccountHandler)
			require.Equal(t, uint64(i+1), u.GetNonce())
			require.Equal(t, big.NewInt(int64(11+i)), u.GetBalance())
			value, _, err := u.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, []byte{byte(i + 1)}, value)
			require.NotEmpty(t, u.GetRootHash())
			if i == 1 {
				got, codeInfo, err := f.AccountsRepository().GetCodeWithBlockInfo(u.GetCodeHash(), opts)
				require.NoError(t, err)
				require.Equal(t, code, got)
				require.Equal(t, root, codeInfo.GetRootHash())
			}
			observation.DataRoots = append(observation.DataRoots, bytes.Clone(u.GetRootHash()))
		}
	}

	peerID := bytes.Repeat([]byte{0x72}, 96)
	account, err := f.PeerAccounts().LoadAccount(peerID)
	require.NoError(t, err)
	peer := account.(state.PeerAccountHandler)
	require.NoError(t, peer.SetBLSPublicKey(peerID))
	require.NoError(t, peer.SetRewardAddress(eoa))
	peer.SetRating(11)
	require.NoError(t, f.PeerAccounts().SaveAccount(peer))
	peerRoot, err := f.PeerAccounts().Commit()
	require.NoError(t, err)
	require.Zero(t, f.PeerAccounts().JournalLen())
	peerTrie, err := f.PeerAccounts().GetTrie(peerRoot)
	require.NoError(t, err)
	raw, _, err := peerTrie.Get(peerID)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	found, err := f.PeerAccounts().GetExistingAccount(peerID)
	require.NoError(t, err)
	require.Equal(t, uint32(11), found.(state.PeerAccountHandler).GetRating())
	require.Equal(t, eoa, found.(state.PeerAccountHandler).GetRewardAddress())
	observation.PeerRoot, observation.PeerRecord = bytes.Clone(peerRoot), bytes.Clone(raw)
	require.Zero(t, writer.JournalLen())
	return observation
}

func TestQualR38SP220OrdinaryFactoryObservation(t *testing.T) {
	for _, proposal := range []bool{false, true} {
		t.Run(fmt.Sprint(proposal), func(t *testing.T) {
			f, chain := r38SP220StateFactory(t, nil)
			observation := r38SP220ObserveOrdinary(t, f, chain, proposal)
			encoded, err := json.Marshal(observation)
			require.NoError(t, err)
			t.Logf("SP220_ORDINARY_FACTORY %t %s", proposal, encoded)
		})
	}
}
