package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Genuine native record reader on a normal pre-SETUP component state: no
// installed roles, no externally invented authority and no activation call.
func TestQualF5Owner205NativeFTAdminTarget(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	mar := &marshal.GogoProtoMarshalizer{}
	codec, err := newRegistrationRecords(store, mar, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	manager := ReservedManagerAddress()
	origin := sp232Holder(1, 7)
	sp238Put(t, store, []byte(reservedManagerKey), manager)
	token := []byte(sp238SToken)
	nativeAccount, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	record := &systemSmartContracts.ESDTDataV2{OwnerAddress: manager, TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true}
	raw, err := mar.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, nativeAccount.(state.UserAccountHandler).SaveKeyValue(token, raw))
	ordinary := []byte("ORD-abcdef")
	record.OwnerAddress = sp232Holder(1, 8)
	raw, err = mar.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, nativeAccount.(state.UserAccountHandler).SaveKeyValue(ordinary, raw))
	require.NoError(t, store.SaveAccount(nativeAccount))
	_, err = store.Commit()
	require.NoError(t, err)
	root, err := store.RootHash()
	require.NoError(t, err)
	journal := store.JournalLen()
	account, err := codec.state.systemAccount()
	require.NoError(t, err)
	actualManager, err := committedReservedManagerAccount(account)
	require.NoError(t, err)
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, mar)
	require.NoError(t, err)
	meter := &sp237Meter{AccountsAdapter: store}
	measuredCodec, err := newRegistrationRecords(meter, mar, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	measuredReader, err := systemSmartContracts.NewDRWABurnRoleReader(meter, mar)
	require.NoError(t, err)
	flags := tokenAdminFlags(vm.DRWATokenAdminRecord{CanAddSpecialRoles: true})
	for _, plan := range []string{"preserve-and-close", "burn-and-retire"} {
		for _, roles := range [][]string{{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, {core.ESDTRoleLocalMint}, {core.ESDTRoleLocalBurn}} {
			assigned := make(map[string][][]byte)
			for _, r := range roles {
				assigned[r] = [][]byte{origin}
			}
			binding := sp238AdminBindings(assigned, roles...)
			ceb := &cebBody{token: token, epoch: 1, tokenType: uint32(core.Fungible), supplyOrigin: origin,
				closurePlan: []byte(plan), tokenAdminRoleBindings: binding,
				expectedTokenAdminStateHash: sp238AdminHash(token, 1, manager, core.FungibleESDT, flags, binding, 3)}
			if len(roles) == 2 {
				require.NoError(t, verifyNativeFTAdminTarget(codec, actualManager, reader, ceb, 3))
				work := meter.measure(t, func() error {
					return verifyNativeFTAdminTarget(measuredCodec, actualManager, measuredReader, ceb, 3)
				})
				require.Zero(t, work.Writes)
				t.Logf("FT target derivation %s work=%+v existing store price=%d", plan, work, sp238CarrierPriced(work))
			} else {
				require.ErrorIs(t, verifyNativeFTAdminTarget(codec, actualManager, reader, ceb, 3), ErrSetupAdminState)
			}
		}
	}
	both := []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}
	pair := sp238AdminBindings(map[string][][]byte{both[0]: {origin}, both[1]: {origin}}, both...)
	target := &cebBody{token: token, epoch: 1, tokenType: uint32(core.Fungible), supplyOrigin: origin,
		tokenAdminRoleBindings: pair, expectedTokenAdminStateHash: sp238AdminHash(token, 1, manager, core.FungibleESDT, flags, pair, 3)}
	// Ordinary preconditions that may not yet exist during preparation.
	emptyStore := qualRegistrationStore(t, 0)
	_, err = CommittedReservedManager(emptyStore)
	require.Error(t, err)
	require.Error(t, verifyNativeFTAdminTarget(codec, nil, reader, target, 3))
	require.Error(t, verifyNativeFTAdminTarget(codec, actualManager, reader, nil, 3))
	missing := *target
	missing.token = []byte("NEXT-abcdef")
	require.Error(t, verifyNativeFTAdminTarget(codec, actualManager, reader, &missing, 3))
	ordinaryTarget := *target
	ordinaryTarget.token = ordinary
	require.ErrorIs(t, verifyNativeFTAdminTarget(codec, actualManager, reader, &ordinaryTarget, 3), ErrSetupAdminState)
	unselected := *target
	unselected.tokenAdminRoleBindings = nil
	require.Error(t, verifyNativeFTAdminTarget(codec, actualManager, reader, &unselected, 3))
	// A different genuine target selection must not reuse this old target digest.
	different := *target
	different.supplyOrigin = sp232Holder(1, 8)
	require.ErrorIs(t, verifyNativeFTAdminTarget(codec, actualManager, reader, &different, 3), ErrSetupAdminState)
	stale := *target
	stale.expectedTokenAdminStateHash = sp238AdminHash(token, 2, manager, core.FungibleESDT, flags, pair, 3)
	require.ErrorIs(t, verifyNativeFTAdminTarget(codec, actualManager, reader, &stale, 3), ErrSetupAdminState)

	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, store.JournalLen())
	unchanged, err := reader.TokenAdminRecord(token)
	require.NoError(t, err)
	require.Empty(t, unchanged.Roles)
}
