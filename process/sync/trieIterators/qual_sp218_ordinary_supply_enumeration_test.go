package trieIterators

import (
	"context"
	"errors"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext/esdtSupply"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/testscommon/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Compose the existing ordinary read-only iterator fixture with the real
// recomputed-report store and history readback. No account or trie is
// written: the source adapter provides only already-decoded ordinary leaves.
func TestQualSP218OrdinarySupplyEnumerationReopen(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	const fungible = "TKN-00aacc"
	const collection = "SFT-00aabb"
	type sourceRow struct {
		account state.UserAccountHandler
		leaf    core.KeyValueHolder
	}
	fixture := func(label string, fungibleValue, sftValue int64) sourceRow {
		address := []byte(label)
		root := []byte("ordinary-root-" + label)
		account, err := accounts.NewUserAccount(address, &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
		require.NoError(t, err)
		account.SetRootHash(root)

		// Same ordinary fixture names and nonce representation as the
		// existing read-only iterator tests. No storage-key write occurs.
		fungibleBytes, err := codec.Marshal(&esdt.ESDigitalToken{Value: big.NewInt(fungibleValue)})
		require.NoError(t, err)
		sftBytes, err := codec.Marshal(&esdt.ESDigitalToken{Value: big.NewInt(sftValue)})
		require.NoError(t, err)
		fungibleKey := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + fungible)
		sftKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+collection), byte(37))
		account.SetDataTrie(&trie.TrieStub{
			RootCalled: func() ([]byte, error) { return root, nil },
			GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, selected []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
				require.Equal(t, root, selected)
				ch.LeavesChan <- keyValStorage.NewKeyValStorage(fungibleKey, fungibleBytes)
				ch.LeavesChan <- keyValStorage.NewKeyValStorage(sftKey, sftBytes)
				ch.LeavesChan <- keyValStorage.NewKeyValStorage([]byte("ordinary-note"), []byte("not a token"))
				close(ch.LeavesChan)
				return nil
			},
		})
		sourceBytes, err := codec.Marshal(&accounts.UserAccountData{Address: address, RootHash: root})
		require.NoError(t, err)
		return sourceRow{account: account, leaf: keyValStorage.NewKeyValStorage(address, sourceBytes)}
	}
	rows := []sourceRow{fixture("ordinary-alpha", 37, 1), fixture("ordinary-beta", 5, 3)}
	mainRoot := []byte("ordinary-main-root")
	lookups := make(map[string]int)
	source := &stateMock.AccountsStub{
		RootHashCalled: func() ([]byte, error) { return mainRoot, nil },
		GetAllLeavesCalled: func(ch *common.TrieIteratorChannels, _ context.Context, selected []byte, _ common.TrieLeafParser) error {
			require.Equal(t, mainRoot, selected)
			for _, row := range rows {
				ch.LeavesChan <- row.leaf
			}
			close(ch.LeavesChan)
			return nil
		},
		GetExistingAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
			for _, row := range rows {
				if string(row.account.AddressBytes()) == string(address) {
					lookups[string(address)]++
					return row.account, nil
				}
			}
			return nil, errors.New("ordinary account not in fixture")
		},
	}

	path := filepath.Join(t.TempDir(), "ordinary-supply-report")
	withStorer := func(fn func(storage.Storer)) {
		t.Helper()
		mem, err := cache.NewLRUCache(16)
		require.NoError(t, err)
		db, err := database.NewSerialDB(path, 1, 10, 4, 0)
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(mem, db)
		require.NoError(t, err)
		defer func() { require.NoError(t, unit.Close()) }()
		fn(unit)
	}
	withStorer(func(unit storage.Storer) {
		store := dataRetriever.NewChainStorer()
		store.AddStorer(dataRetriever.ESDTSuppliesUnit, unit)
		supplies, err := NewTokensSuppliesProcessor(ArgsTokensSuppliesProcessor{StorageService: store, Marshaller: codec})
		require.NoError(t, err)
		iterator, err := NewTrieAccountsIterator(ArgsTrieAccountsIterator{Accounts: source, Marshaller: codec})
		require.NoError(t, err)
		require.NoError(t, iterator.Process(supplies.HandleTrieAccountIteration))
		require.Equal(t, map[string]int{"ordinary-alpha": 1, "ordinary-beta": 1}, lookups)
		require.NoError(t, supplies.SaveSupplies())
	})

	withStorer(func(unit storage.Storer) {
		history, err := esdtSupply.NewSuppliesProcessor(codec, unit, &storageStubs.StorerStub{}, &storageStubs.StorerStub{})
		require.NoError(t, err)
		for id, expected := range map[string]int64{fungible: 42, collection: 4, collection + "-25": 4} {
			value, err := history.GetESDTSupply(id)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(expected), value.Supply)
			require.True(t, value.RecomputedSupply)
			require.Zero(t, value.Minted.Sign())
			require.Zero(t, value.Burned.Sign())
		}
		missing, err := history.GetESDTSupply("ORDINARY-000001")
		require.NoError(t, err)
		require.Zero(t, missing.Supply.Sign())
		require.False(t, missing.RecomputedSupply)
	})
}

// The existing local reporting writer must preserve ordinary dependency
// errors and must not call storage when its codec cannot encode a report.
func TestQualSP218OrdinarySupplyReportDependencyErrors(t *testing.T) {
	unavailable := errors.New("ordinary report dependency unavailable")
	const id = "TKN-00aacc"
	for _, tc := range []struct {
		name      string
		makeCodec func(*testing.T) marshal.Marshalizer
		wantCalls int
	}{
		{name: "codec", makeCodec: func(t *testing.T) marshal.Marshalizer {
			return &marshallerMock.MarshalizerStub{MarshalCalled: func(value interface{}) ([]byte, error) {
				report, ok := value.(*esdtSupply.SupplyESDT)
				require.True(t, ok)
				require.Equal(t, big.NewInt(42), report.Supply)
				require.True(t, report.RecomputedSupply)
				return nil, unavailable
			}}
		}, wantCalls: 0},
		{name: "store", makeCodec: func(*testing.T) marshal.Marshalizer { return &marshal.GogoProtoMarshalizer{} }, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec := tc.makeCodec(t)
			store := dataRetriever.NewChainStorer()
			calls := 0
			store.AddStorer(dataRetriever.ESDTSuppliesUnit, &storageStubs.StorerStub{
				PutCalled: func(key, value []byte) error {
					calls++
					require.Equal(t, []byte(id), key)
					report := &esdtSupply.SupplyESDT{}
					require.NoError(t, codec.Unmarshal(report, value))
					require.Equal(t, big.NewInt(42), report.Supply)
					require.True(t, report.RecomputedSupply)
					return unavailable
				},
			})
			supplies, err := NewTokensSuppliesProcessor(ArgsTokensSuppliesProcessor{StorageService: store, Marshaller: codec})
			require.NoError(t, err)
			supplies.addToBalance([]byte(id), 0, big.NewInt(42))
			require.ErrorIs(t, supplies.SaveSupplies(), unavailable)
			require.Equal(t, tc.wantCalls, calls)
		})
	}
}

// An ordinary read dependency can fail before a supply report exists. Keep
// the valid fixture value separate from the injected codec/channel error.
func TestQualSP218OrdinarySupplyEnumerationDependencyErrors(t *testing.T) {
	unavailable := errors.New("ordinary enumeration dependency unavailable")
	validCodec := &marshal.GogoProtoMarshalizer{}
	encoded, err := validCodec.Marshal(&esdt.ESDigitalToken{Value: big.NewInt(7)})
	require.NoError(t, err)
	key := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + "TKN-00aacc")
	for _, tc := range []struct {
		name      string
		makeCodec func(*testing.T) marshal.Marshalizer
		send      func(*common.TrieIteratorChannels)
	}{
		{name: "codec", makeCodec: func(t *testing.T) marshal.Marshalizer {
			return &marshallerMock.MarshalizerStub{UnmarshalCalled: func(value interface{}, body []byte) error {
				require.IsType(t, &esdt.ESDigitalToken{}, value)
				require.Equal(t, encoded, body)
				return unavailable
			}}
		}, send: func(ch *common.TrieIteratorChannels) {
			ch.LeavesChan <- keyValStorage.NewKeyValStorage(key, encoded)
		}},
		{name: "iterator", makeCodec: func(*testing.T) marshal.Marshalizer { return validCodec }, send: func(ch *common.TrieIteratorChannels) {
			ch.ErrChan.WriteInChanNonBlocking(unavailable)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := []byte("ordinary-source-root")
			account, err := accounts.NewUserAccount([]byte("ordinary-source"), &trie.DataTrieTrackerStub{}, &trie.TrieLeafParserStub{})
			require.NoError(t, err)
			account.SetRootHash(root)
			account.SetDataTrie(&trie.TrieStub{
				RootCalled: func() ([]byte, error) { return root, nil },
				GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, selected []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
					require.Equal(t, root, selected)
					tc.send(ch)
					close(ch.LeavesChan)
					return nil
				},
			})
			store := dataRetriever.NewChainStorer()
			supplies, err := NewTokensSuppliesProcessor(ArgsTokensSuppliesProcessor{StorageService: store, Marshaller: tc.makeCodec(t)})
			require.NoError(t, err)
			require.ErrorIs(t, supplies.HandleTrieAccountIteration(account), unavailable)
			require.Empty(t, supplies.tokensSupplies)
		})
	}
}
