package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The classified setup construction binds the real pre-seal reader and the
// exact original importer/funding/convergence owners. These are ordinary
// in-process role state fixtures, not authority, finality or OPEN evidence.
func TestQualF5NativeFTSupplyRolePairPreSeal(t *testing.T) {
	for _, plan := range []string{"preserve-and-close", "burn-and-retire"} {
		for _, tc := range []struct {
			name  string
			roles []string
			ready bool
		}{
			{"pair", []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, true},
			{"awaiting-burn", []string{core.ESDTRoleLocalMint}, false},
			{"awaiting-mint", []string{core.ESDTRoleLocalBurn}, false},
		} {
			t.Run(plan+"/"+tc.name, func(t *testing.T) {
				n := newSP222Node(t, core.MetachainShardId, true)
				sp238Put(t, n.faults, []byte(registryCountKey), make([]byte, 8))
				_, err := n.store.Commit()
				require.NoError(t, err)
				importer := n.imp
				h := importer.args.Hasher
				bound := importer.args.MaxRecordBytes
				gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.faults, Marshaller: n.mar, Hasher: h, RecordBytes: bound})
				require.NoError(t, err)
				require.NoError(t, gate.InstallCEBDecoder())
				funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: n.faults, Marshaller: n.mar, Hasher: h, RecordBytes: bound,
					Block: importer, Prices: &f1EmergencyPrice{}, Limits: sp223Ample()})
				require.NoError(t, err)
				seal, err := NewLifecycleSealOrigin(ArgsLifecycleSealOrigin{Accounts: n.faults, Marshaller: n.mar, Hasher: h, RecordBytes: bound,
					Funding: funding, Dependencies: gate, Shards: 3})
				require.NoError(t, err)
				host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: n.faults, Records: seal.codec, Block: importer, Reader: importer.reader,
					Limits: sp223Ample(), EvidenceBytes: bound, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilySetup: seal}})
				require.NoError(t, err)
				origin, err := NewSetupOrigin(ArgsSetupOrigin{Seal: seal, Host: host, Funding: funding, AmountBytes: 32})
				require.NoError(t, err)
				ops := &SetupOperations{args: ArgsSetupOperations{Origin: origin}}
				origin.RequirePreSealAdminPhase()
				ops.RequirePreOpenInventory()
				open, err := NewOpenEffects(ArgsOpenEffects{Accounts: n.faults, Marshaller: n.mar, Hasher: h, RecordBytes: bound})
				require.NoError(t, err)
				reader, err := systemSmartContracts.NewDRWABurnRoleReader(n.faults, n.mar)
				require.NoError(t, err)
				// A standalone admin reader is valid component data, but
				// cannot be used as the classified construction's verifier.
				standalone, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: n.faults, Marshaller: n.mar, Hasher: h,
					RecordBytes: bound, Shards: 3, Reader: reader, OpenEffects: open.Read})
				require.NoError(t, err)
				other := &SetupOperations{args: ArgsSetupOperations{Origin: origin}}
				other.RequirePreOpenInventory()
				require.NoError(t, other.SetAdminStateVerifier(standalone))
				require.ErrorIs(t, other.BindNativeSetupEmergency(importer), ErrSetupTransition)
				require.NoError(t, ops.BindNativeSetupEmergency(importer))
				require.True(t, ops.nativeOpenOwnersRequired)
				require.ErrorIs(t, ops.SetAdminStateVerifier(standalone), ErrSetupTransition)
				require.NoError(t, ops.BindNativePreSealAdmin(open, reader))
				admin := ops.admin.(*SetupAdminState)
				require.True(t, admin.requireOriginFTRolePair)

				holder := sp232Holder(1, 7)
				manager := ReservedManagerAddress()
				bindings := map[string][][]byte{}
				var assigned [][]byte
				for _, role := range tc.roles {
					bindings[role] = [][]byte{holder}
					assigned = append(assigned, []byte(role))
				}
				encodedBindings := sp238AdminBindings(bindings, tc.roles...)
				flags := tokenAdminFlags(vm.DRWATokenAdminRecord{CanAddSpecialRoles: true})
				ceb := sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
					b.tokenType = uint32(core.Fungible)
					b.supplyOrigin, b.supplyOriginShard = holder, 1
					b.tokenAdminRoleBindings = encodedBindings
					b.expectedTokenAdminStateHash = sp238AdminHash(b.token, b.epoch, manager, core.FungibleESDT, flags, encodedBindings, 3)
				})
				ceb.install(t, gate, -1)
				token := ceb.body.token
				sp238Put(t, n.faults, []byte(reservedManagerKey), manager)
				record, err := n.mar.Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: manager, TokenType: []byte(core.FungibleESDT),
					CanAddSpecialRoles: true, SpecialRoles: []*systemSmartContracts.ESDTRoles{{Address: holder, Roles: assigned}}})
				require.NoError(t, err)
				account, err := n.faults.LoadAccount(core.ESDTSCAddress)
				require.NoError(t, err)
				require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, record))
				require.NoError(t, n.faults.SaveAccount(account))
				require.NoError(t, open.Initialize(token))
				_, err = n.store.Commit()
				require.NoError(t, err)
				root, err := n.store.RootHash()
				require.NoError(t, err)
				journal := n.store.JournalLen()

				actual, err := admin.verifyMetaSetupAdminState(token, 1, ceb.hash)
				if tc.ready {
					require.NoError(t, err)
					require.Equal(t, ceb.body.expectedTokenAdminStateHash, actual)
					// Even the correct pair cannot pass the full seal without
					// genuine all-shard pre-seal phase receipts.
					require.ErrorIs(t, admin.VerifySetupAdminState(token, 1, ceb.hash), ErrSetupAdminState)
				} else {
					require.ErrorIs(t, err, ErrSetupAdminState)
					require.Empty(t, actual)
				}
				after, err := n.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, n.store.JournalLen())
			})
		}
	}
}
