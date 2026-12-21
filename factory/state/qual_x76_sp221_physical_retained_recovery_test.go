package state_test

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory"
	stateComp "github.com/multiversx/mx-chain-go/factory/state"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
	factoryMock "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// SP2-21 P-05/IA-05: a failed account rollback cannot commit a later mutation
// over a physically retained protected child. Close both native stores, reopen
// the LevelDB units and resolve the child from the committed main root. The
// retained root/epoch is a labelled fixture; SP2-22 owns its authentication.
func TestQualX76SP221PhysicalRetainedChildAfterFailedRollback(t *testing.T) {
	dir := t.TempDir()
	var retained common.RootHashHolder
	startup := r38SP220StartupFixture()
	nativeCore := factoryMock.NewCoreComponentsHolderStubFromRealComponent(componentsMock.GetCoreComponents())
	nativeCore.InternalMarshalizerCalled = func() marshal.Marshalizer { return &marshal.GogoProtoMarshalizer{} }
	startup.NativeInventory = true
	startup.OpenCheckpoints = func(_ dataRetriever.StorageService, _ common.Trie) (*state.ProtectedChildCheckpoints, error) {
		return &state.ProtectedChildCheckpoints{
			Retained:    func() ([]common.RootHashHolder, error) { return []common.RootHashHolder{retained}, nil },
			MaxLocators: startup.MaxLocators, MaxCheckpoints: startup.MaxCheckpoints, MaxBytes: startup.MaxBytes,
		}, nil
	}
	open := func() factory.StateComponentsHandler {
		args := r38SP220StartupArgs(t,
			integrationtests.CreateStorer(filepath.Join(dir, "users")),
			integrationtests.CreateStorer(filepath.Join(dir, "peers")))
		args.ProtectedChildStartup = &startup
		args.Core = nativeCore
		factory, err := stateComp.NewStateComponentsFactory(args)
		require.NoError(t, err)
		managed, err := stateComp.NewManagedStateComponents(factory)
		require.NoError(t, err)
		require.NoError(t, managed.Create())
		return managed
	}
	retained = holders.NewRootHashHolder(common.EmptyTrieHash, core.OptionalUint32{Value: 1, HasValue: true})
	first := open()
	writer := first.AccountsAdapter().(*state.AccountsDB)
	frame := func(fields ...[]byte) []byte {
		var out []byte
		for _, field := range fields {
			out = append(out, 0x0a)
			out = binary.AppendUvarint(out, uint64(len(field)))
			out = append(out, field...)
		}
		return out
	}
	token := []byte("POSI-abcdef")
	key := append([]byte(core.ProtectedKeyPrefix+"DRWA@positions@"), frame(token)...)
	position := func(root []byte, amount byte) []byte {
		var value []byte
		if amount != 0 {
			value = []byte{amount}
		}
		return frame([]byte{0, 0, 0, 1}, token, binary.BigEndian.AppendUint32(nil, uint32(core.Fungible)),
			[]byte{1}, root, value, make([]byte, 8))
	}
	before := position(common.EmptyTrieHash, 0)
	decoder, err := drwa.NewSupplyPositionRootDecoder(nativeCore.InternalMarshalizer(), nativeCore.Hasher(), 4096, 32)
	require.NoError(t, err)
	decodedRoot, err := decoder(core.SystemAccountAddress, key, before)
	require.NoError(t, err)
	require.Equal(t, common.EmptyTrieHash, decodedRoot)
	account, err := writer.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, before))
	require.NoError(t, writer.SaveAccount(account))
	_, err = writer.Commit()
	require.NoError(t, err)
	leaf := core.TrieData{Key: []byte("retained-leaf"), Value: []byte("committed"), Version: core.AutoBalanceEnabled}
	var childRoot []byte
	_, err = writer.StageDerivedProtectedChildTrie(core.SystemAccountAddress, key, before, [][]byte{leaf.Key},
		func(current []core.TrieData) ([]core.TrieData, error) {
			require.Len(t, current, 1)
			require.Empty(t, current[0].Value)
			return []core.TrieData{leaf}, nil
		}, func(root []byte) ([]byte, error) {
			childRoot = bytes.Clone(root)
			next := position(root, 1)
			decoded, decodeErr := decoder(core.SystemAccountAddress, key, next)
			require.NoError(t, decodeErr)
			require.Equal(t, root, decoded)
			return next, nil
		})
	require.NoError(t, err)
	committedRoot, err := writer.Commit()
	require.NoError(t, err)
	retained = holders.NewRootHashHolder(bytes.Clone(committedRoot), core.OptionalUint32{Value: 2, HasValue: true})
	resolve := func(db *state.AccountsDB) {
		t.Helper()
		refs, e := db.ProtectedChildResolver()(retained)
		require.NoError(t, e)
		require.Len(t, refs, 1)
		require.Equal(t, childRoot, refs[0].RootHash())
		require.NoError(t, refs[0].Verify())
		got, e := db.ReadProtectedChildLeaves(core.SystemAccountAddress, key, position(childRoot, 1), [][]byte{leaf.Key})
		require.NoError(t, e)
		require.Equal(t, []core.TrieData{leaf}, got)
	}
	resolve(writer)
	writer.EnforceRollbackFailure()
	account, err = writer.LoadAccount(bytes.Repeat([]byte{0x76}, 32))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1)))
	require.NoError(t, writer.SaveAccount(account))
	require.Positive(t, writer.JournalLen())
	err = writer.RevertToSnapshot(-1)
	require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
	require.ErrorIs(t, writer.RollbackFailure(), state.ErrSnapshotValueOutOfBounds)
	_, err = writer.Commit()
	require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
	require.NoError(t, writer.RecreateTrie(holders.NewDefaultRootHashesHolder(committedRoot)))
	require.Zero(t, writer.JournalLen())
	resolve(writer)
	require.NoError(t, first.Close())

	second := open()
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	for _, adapter := range []state.AccountsAdapter{second.AccountsAdapter(), second.AccountsAdapterProposal()} {
		require.NoError(t, adapter.RecreateTrie(holders.NewDefaultRootHashesHolder(committedRoot)))
		root, e := adapter.RootHash()
		require.NoError(t, e)
		require.Equal(t, committedRoot, root)
		require.Zero(t, adapter.JournalLen())
		resolve(adapter.(*state.AccountsDB))
	}
	wrongEpoch := holders.NewRootHashHolder(committedRoot, core.OptionalUint32{Value: 3, HasValue: true})
	refs, err := second.AccountsAdapter().(*state.AccountsDB).ProtectedChildResolver()(wrongEpoch)
	require.Error(t, err, "equal physical root with a foreign epoch cannot replace retention")
	require.Nil(t, refs)
}
