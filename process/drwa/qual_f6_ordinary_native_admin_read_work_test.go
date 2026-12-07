package drwa

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type ordinaryAdminReadWork struct {
	AccountReads, ValueReads, ValueBytes, ValueDepth        int
	StoreGets, StoreReadBytes, StorePuts, StoreWrittenBytes int
}

type ordinaryAdminReadStore struct {
	state.AccountsAdapter
	work *ordinaryAdminReadWork
}

type ordinaryAdminReadAccount struct {
	state.UserAccountHandler
	work *ordinaryAdminReadWork
}

func (s *ordinaryAdminReadStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	s.work.AccountReads++
	if err != nil {
		return nil, err
	}
	return &ordinaryAdminReadAccount{UserAccountHandler: account.(state.UserAccountHandler), work: s.work}, nil
}

func (a *ordinaryAdminReadAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, depth, err := a.UserAccountHandler.RetrieveValue(key)
	a.work.ValueReads++
	if err == nil {
		a.work.ValueBytes += len(value)
		a.work.ValueDepth += int(depth)
	}
	return value, depth, err
}

// Use the same native account fixture, trie level and Gogo codec as the
// ordinary materialization-data test, with delegates at the real backing
// read boundary. No pricing, tariff, allocation or authority is selected.
func ordinaryAdminReadDB(t *testing.T, backing *testscommon.MemDbMock, work *ordinaryAdminReadWork) *state.AccountsDB {
	t.Helper()
	cfg, _ := qualContainmentArgs(t, backing)
	store := &storageManager.StorageManagerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			value, err := backing.Get(key)
			work.StoreGets++
			if err == nil {
				work.StoreReadBytes += len(value)
			}
			return value, err
		},
		PutCalled: func(key, value []byte) error {
			err := backing.Put(key, value)
			work.StorePuts++
			if err == nil {
				work.StoreWrittenBytes += len(value)
			}
			return err
		},
		GetStateStatsHandlerCalled: backing.GetStateStatsHandler, GetIdentifierCalled: backing.GetIdentifier,
	}
	store.GetFromCurrentEpochCalled = store.GetCalled
	nativeTrie, err := trie.NewTrie(store, cfg.Marshaller, cfg.Hasher, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), 5)
	require.NoError(t, err)
	cfg.Trie = nativeTrie
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	return db
}

// Measure the existing ordinary ESDT data shape from F5's signed
// TestOrdinaryNativeMaterializationPropertyReadback at the exact native
// TokenAdminRecord reader. Work is measured after a cold reopen, followed by
// the existing role and family reader calls. No registration/readiness or
// manager record, actual selected CEB, effect, or operation is constructed.
func TestQualF6OrdinaryNativeAdminReadWork(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	codec := &marshal.GogoProtoMarshalizer{}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			backing := testscommon.NewMemDbMock()
			work := &ordinaryAdminReadWork{}
			db := ordinaryAdminReadDB(t, backing, work)
			token := []byte("SAMPLE-abcdef")
			ordinaryOwner := bytes.Repeat([]byte{1}, 32)
			creator := family != core.FungibleESDT
			ordinary := &systemSmartContracts.ESDTDataV2{
				OwnerAddress: ordinaryOwner, TokenName: []byte("Ordinary"), TickerName: []byte("SAMPLE"),
				TokenType: []byte(family), CanAddSpecialRoles: true, CanTransferNFTCreateRole: creator,
			}
			raw, err := codec.Marshal(ordinary)
			require.NoError(t, err)
			account, err := db.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
			require.NoError(t, db.SaveAccount(account))
			root, err := db.Commit()
			require.NoError(t, err)

			cold := ordinaryAdminReadDB(t, backing, work)
			require.NoError(t, cold.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			before, err := cold.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, before)
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(&ordinaryAdminReadStore{AccountsAdapter: cold, work: work}, codec)
			require.NoError(t, err)
			observe := func() ordinaryAdminReadWork {
				got := *work
				*work = ordinaryAdminReadWork{}
				return got
			}
			_ = observe()
			admin, err := reader.TokenAdminRecord(token)
			require.NoError(t, err)
			adminWork := observe()
			require.Equal(t, vm.DRWATokenAdminRecord{Owner: ordinaryOwner, TokenType: []byte(family), CanAddSpecialRoles: true, CanTransferNFTCreateRole: creator}, admin)
			require.True(t, setupManagerPropertiesMatch(admin, family))
			role, err := reader.HasBurnForAllRole(token)
			require.NoError(t, err)
			require.False(t, role)
			roleWork := observe()
			observedFamily, err := reader.TokenFamily(token)
			require.NoError(t, err)
			require.Equal(t, []byte(family), observedFamily)
			familyWork := observe()
			for _, measured := range []ordinaryAdminReadWork{adminWork, roleWork, familyWork} {
				require.Equal(t, 1, measured.AccountReads)
				require.Equal(t, 1, measured.ValueReads)
				require.Equal(t, len(raw), measured.ValueBytes)
				require.Zero(t, measured.StorePuts)
				require.Zero(t, measured.StoreWrittenBytes)
			}
			require.Positive(t, adminWork.StoreGets)
			require.Positive(t, adminWork.StoreReadBytes)
			after, err := cold.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Zero(t, cold.JournalLen())
			receipt, err := json.Marshal(struct {
				Family                  string
				EncodedBytes            int
				Admin, Role, FamilyRead ordinaryAdminReadWork
			}{family, len(raw), adminWork, roleWork, familyWork})
			require.NoError(t, err)
			t.Logf("ordinary native admin read work %s", receipt)
		})
	}
}
