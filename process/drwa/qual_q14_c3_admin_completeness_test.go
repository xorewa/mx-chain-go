package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Synthetic component qualification only: a single CEB, the native meta
// record and all three bounded native inventories. The fixtures do not
// attest canonical remote finality or mutation fences. In particular the
// inventories are never installed as the metachain's evidence provider.
func TestQualQ14C3AdminCompletenessAcrossNativeStores(t *testing.T) {
	token := []byte(sp238SToken)
	origin := sp232Holder(1, 0x61)
	manager := ReservedManagerAddress()
	m := &marshal.GogoProtoMarshalizer{}
	roles := [][]byte{[]byte(core.ESDTRoleLocalBurn), []byte(core.ESDTRoleLocalMint)}
	bindings := sp238AdminBindings(map[string][][]byte{
		core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin},
	}, core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint)
	flags := tokenAdminFlags(vm.DRWATokenAdminRecord{CanAddSpecialRoles: true})
	expected := sp238AdminHash(token, 1, manager, core.FungibleESDT, flags, bindings, 3)
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = origin, 1
		b.tokenAdminRoleBindings = bindings
		b.expectedTokenAdminStateHash = expected
	})

	put := func(t *testing.T, store *qualNativeStore, address, key, value []byte) {
		t.Helper()
		account, err := store.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
		require.NoError(t, store.SaveAccount(account))
	}
	w := sp238SSetupMetaWithCEB(t, ceb)
	meta := w.meta.store
	record, err := m.Marshal(&systemSmartContracts.ESDTDataV2{
		OwnerAddress: manager, TokenType: []byte(core.FungibleESDT),
		CanAddSpecialRoles: true,
		SpecialRoles:       []*systemSmartContracts.ESDTRoles{{Address: origin, Roles: roles}},
	})
	require.NoError(t, err)
	put(t, meta, core.ESDTSCAddress, token, record)
	sp238Put(t, meta, []byte(reservedManagerKey), manager)
	effects := sp238SEffects2(t, meta)
	require.NoError(t, effects.Initialize(token))
	_, err = meta.Commit()
	require.NoError(t, err)
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(meta, m)
	require.NoError(t, err)
	admin, err := NewSetupAdminState(ArgsSetupAdminState{
		Accounts: meta, Marshaller: m, Hasher: w.meta.hasher, RecordBytes: 4096,
		Shards: 3, Reader: reader, OpenEffects: effects.Read,
	})
	require.NoError(t, err)

	raw, err := m.Marshal(&esdt.ESDTRoles{Roles: roles})
	require.NoError(t, err)
	roleKey := append([]byte(adminRolesKeyPrefix), token...)
	stores := []*qualNativeStore{meta}
	nodes := make([]*sp238SNode, 3)
	scans := make([]*NativeSetupAdminInventory, 3)
	activation := qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	for id := uint32(0); id < 3; id++ {
		n := sp238SShard(t, id, ceb, activation)
		nodes[id] = n
		stores = append(stores, n.store)
		sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
		if id == 1 {
			put(t, n.store, origin, roleKey, raw)
		}
		// An ordinary account/data trie not named in the CEB.
		put(t, n.store, sp232Holder(id, 0x62), []byte("fixture-data"), []byte{1})
		_, err = n.store.Commit()
		require.NoError(t, err)
		// Reuse the existing F4 experimental fixture bounds, not a
		// proposed production limit or a competent selection.
		scans[id], err = NewNativeSetupAdminInventory(n.withSetup(), 32, 1<<20)
		require.NoError(t, err)
	}

	checkReadOnly := func(t *testing.T, check func()) {
		t.Helper()
		roots := make([][]byte, len(stores))
		journals := make([]int, len(stores))
		for i, store := range stores {
			root, journal := qualSP224State(t, store)
			roots[i], journals[i] = bytes.Clone(root), journal
		}
		check()
		for i, store := range stores {
			root, journal := qualSP224State(t, store)
			require.Equal(t, roots[i], root, "store %d root", i)
			require.Equal(t, journals[i], journal, "store %d journal", i)
		}
	}
	control := func(t *testing.T) {
		t.Helper()
		checkReadOnly(t, func() {
			actual, e := admin.verifyMetaSetupAdminState(token, 1, ceb.hash)
			require.NoError(t, e)
			require.Equal(t, expected, actual)
			for id, scan := range scans {
				require.NoError(t, scan.Verify(token, 1, ceb.hash), "shard %d", id)
			}
			// Complete local observations do not supply an authenticated
			// all-shard seal proof. The metachain must still refuse.
			require.ErrorIs(t, admin.VerifySetupAdminState(token, 1, ceb.hash), ErrSetupAdminState)
		})
	}
	control(t)

	for id, n := range nodes {
		t.Run(fmt.Sprintf("unlisted_shard_%d", id), func(t *testing.T) {
			unlisted := sp232Holder(uint32(id), 0x62)
			// Negative fixture: one unexpected native assignment in
			// the committed store; all other inputs remain fixed.
			put(t, n.store, unlisted, roleKey, raw)
			_, e := n.store.Commit()
			require.NoError(t, e)
			checkReadOnly(t, func() {
				require.ErrorIs(t, scans[id].Verify(token, 1, ceb.hash), ErrSetupAdminState)
			})
			put(t, n.store, unlisted, roleKey, nil)
			_, e = n.store.Commit()
			require.NoError(t, e)
			control(t)
		})
	}
}
