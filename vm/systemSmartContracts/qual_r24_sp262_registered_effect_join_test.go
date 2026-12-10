package systemSmartContracts

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm/mock"
	"github.com/stretchr/testify/require"
)

// Synthetic A02 component join. Use the actual native allocation and its
// committed ESDT record, then run the native manager mutation for each
// selected role operation against that record. The classified predicate,
// verified administrative context, and application of the VM storage output
// are explicitly test suppliers; this is not an original cross-shard ACK,
// requalification, terminal seal or admitted workflow.
func TestQualR24SP262RegisteredManagerEffectsAcrossReopen(t *testing.T) {
	for _, family := range append([]string{core.FungibleESDT}, qualSP236Families...) {
		t.Run(family, func(t *testing.T) {
			e, _, store, registrar, candidate, request := qualNativeRegistration(t)
			request.family = []byte(family)
			if family != core.FungibleESDT {
				request.properties = append(request.properties, []byte(canTransferNFTCreateRole), []byte("true"))
			}
			require.NoError(t, e.registerDRWAToken(registrar, request))
			roots, outputs, err := candidate.Commit()
			require.NoError(t, err)
			require.Len(t, outputs, 1)
			require.Len(t, outputs[0].ReturnData, 1)
			id := bytes.Clone(outputs[0].ReturnData[0])
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))

			read := func() *ESDTDataV2 {
				got := &ESDTDataV2{}
				require.NoError(t, e.marshalizer.Unmarshal(got, qualNativeRegistrationValue(t, store, core.ESDTSCAddress, id)))
				return got
			}
			initial := read()
			require.False(t, initial.Upgradable)
			require.Equal(t, request.manager, initial.OwnerAddress)
			require.Empty(t, initial.SpecialRoles)
			require.False(t, initial.NFTCreateStopped)

			// Only the mutable role list and the irreversible stop bit may
			// change. In particular, retain the exact creation property and
			// the entire remaining native record across the test join.
			assertImmutable := func(got *ESDTDataV2) {
				require.False(t, got.Upgradable)
				expected := *initial
				expected.SpecialRoles = got.SpecialRoles
				expected.NFTCreateStopped = got.NFTCreateStopped
				require.Equal(t, &expected, got)
			}
			type effect struct {
				name    string
				do      func(*esdt, drwaManagerContext) error
				roles   map[string][][]byte
				stopped bool
			}
			creator := qualSP236Creator
			successor := qualSP236Successor
			burn := []byte(core.ESDTRoleNFTBurn)
			roles := [][]byte{burn}
			if family != core.NonFungibleESDTv2 && family != core.DynamicNFTESDT {
				roles = append(roles, []byte(core.ESDTRoleNFTAddQuantity))
			}
			create := []byte(core.ESDTRoleNFTCreate)
			grant := func(addr []byte, roles [][]byte) func(*esdt, drwaManagerContext) error {
				return func(e *esdt, a drwaManagerContext) error { return e.drwaManagerSetSpecialRole(a, id, addr, roles) }
			}
			revoke := func(addr []byte, roles [][]byte) func(*esdt, drwaManagerContext) error {
				return func(e *esdt, a drwaManagerContext) error { return e.drwaManagerUnsetSpecialRole(a, id, addr, roles) }
			}
			var effects []effect
			if family == core.FungibleESDT {
				roles = [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}
				effects = []effect{
					{"grant", grant(creator, roles), map[string][][]byte{string(creator): roles}, false},
					{"revoke", revoke(creator, roles), nil, false},
				}
			} else {
				initialRoles := append([][]byte{create}, roles...)
				effects = []effect{
					{"grant", grant(creator, initialRoles), map[string][][]byte{string(creator): initialRoles}, false},
					{"creator transfer", func(e *esdt, a drwaManagerContext) error {
						return e.drwaManagerTransferNFTCreateRole(a, id, creator, successor)
					}, map[string][][]byte{string(creator): roles, string(successor): {create}}, false},
					{"grant successor", grant(successor, roles), map[string][][]byte{string(creator): roles, string(successor): initialRoles}, false},
					{"revoke predecessor", revoke(creator, roles), map[string][][]byte{string(successor): initialRoles}, false},
					{"permanent stop", func(e *esdt, a drwaManagerContext) error {
						return e.drwaManagerStopNFTCreate(a, id)
					}, map[string][][]byte{string(successor): roles}, true},
					{"revoke successor", revoke(successor, roles), nil, true},
				}
			}
			for _, action := range effects {
				t.Run(action.name, func(t *testing.T) {
					// The read adapter consumes the committed native record,
					// never a copied/refabricated prestate for this step.
					args := createDefaultEeiArgs()
					args.UserAccountsDB = store
					args.DRWAClassifier = &publicClassifier{regulated: true} // TEST ONLY one admitted specimen
					args.BlockChainHook = &mock.BlockChainHookStub{
						GetStorageDataCalled: func(address, key []byte) ([]byte, uint32, error) {
							a, err := store.GetExistingAccount(address)
							if err != nil {
								return nil, 0, err
							}
							return a.(state.UserAccountHandler).RetrieveValue(key)
						},
					}
					ctx, err := NewVMContext(args)
					require.NoError(t, err)
					ctx.SetSCAddress(core.ESDTSCAddress)
					scArgs := createMockArgumentsForESDT()
					scArgs.Eei = ctx
					scArgs.ESDTSCAddress = core.ESDTSCAddress
					scArgs.Marshalizer = e.marshalizer
					sc, err := NewESDTSmartContract(scArgs)
					require.NoError(t, err)
					sc.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ESDTFlag, common.MetaESDTSetFlag,
						common.ESDTTransferRoleFlag, common.DynamicESDTFlag, common.ESDTNFTCreateOnMultiShardFlag, common.NFTStopCreateFlag)
					admin := &qualSP234Admin{manager: request.manager} // TEST ONLY verified context / carrier
					admin.onCarry = func() {
						got, err := sc.getExistingToken(id)
						require.NoError(t, err)
						assertImmutable(got)
						require.Equal(t, action.stopped, got.NFTCreateStopped)
					}
					require.NoError(t, action.do(sc, admin))
					require.Equal(t, 1, admin.verified)
					require.Equal(t, 1, admin.carried)
					out := ctx.CreateVMOutput()
					require.Empty(t, out.Logs)
					require.Len(t, out.OutputAccounts, 1)
					esdtOut := out.OutputAccounts[string(core.ESDTSCAddress)]
					require.NotNil(t, esdtOut)
					require.Empty(t, esdtOut.OutputTransfers)
					require.Len(t, esdtOut.StorageUpdates, 1)
					update := esdtOut.StorageUpdates[string(id)]
					require.NotNil(t, update)
					require.Equal(t, id, update.Offset)
					// Test-only application of the emitted native storage
					// update to the existing native account; not an ACK.
					account, err := store.LoadAccount(core.ESDTSCAddress)
					require.NoError(t, err)
					require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(update.Offset, update.Data))
					require.NoError(t, store.SaveAccount(account))
					root, err := store.Commit()
					require.NoError(t, err)
					require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
					got := read()
					assertImmutable(got)
					require.Equal(t, action.stopped, got.NFTCreateStopped)
					actual := make(map[string][][]byte)
					for _, r := range got.SpecialRoles {
						if len(r.Roles) > 0 {
							actual[string(r.Address)] = r.Roles
						}
					}
					require.Len(t, actual, len(action.roles))
					for address, expected := range action.roles {
						require.ElementsMatch(t, expected, actual[address])
					}
				})
			}
		})
	}
}
