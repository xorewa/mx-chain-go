package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// Closing item of SP2-34: "before and after activation" for the public
// denials was argued from the code. Here it is run: through the real system
// VM of a metachain node with the real classifier, every public manager,
// ownership, conversion and supply entry point is denied for the regulated
// token with no activation record, with the record BootstrapDeny and with the
// record Active, and leaves no state; the ordinary token is not denied in any
// of the three.
func TestQualClosingEPublicDenialsBeforeAndAfterActivation(t *testing.T) {
	marshaller := &marshal.GogoProtoMarshalizer{}
	id := bytes.Repeat([]byte{0x1d}, 32)
	frame := func(fields ...[]byte) []byte {
		raw, err := marshaller.Marshal(batch.New(fields...))
		require.NoError(t, err)
		return raw
	}
	token := []byte(qualSP225Regulated)
	states := map[string][]byte{
		"no activation record":      nil,
		"registered, BootstrapDeny": frame(token, id, []byte("BootstrapDeny")),
		"activated, Active":         frame(token, id, []byte("Active"), bytes.Repeat([]byte{0x2c}, 32)),
	}
	for name, record := range states {
		store := qualSP225GenesisStore(t, qualSP225Regulated)
		if record != nil {
			account, err := store.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(
				[]byte(core.ProtectedKeyPrefix+"DRWA@registration@activation@"+qualSP225Regulated), record))
			require.NoError(t, store.SaveAccount(account))
			_, err = store.Commit()
			require.NoError(t, err)
		}
		node := qualSP225MetaNode(t, true, store)
		require.NoError(t, node.owner.BeginExecution())
		require.Len(t, qualSP225PublicMutations, 23)
		for _, function := range qualSP225PublicMutations {
			output, err := node.system.RunSmartContractCall(qualSP225PublicCall(function, qualSP225Regulated))
			require.NoError(t, err, name+": "+function)
			require.Equal(t, vmcommon.UserError, output.ReturnCode, name+": "+function)
			require.Equal(t, qualSP225Denied, output.ReturnMessage, name+": "+function)
			node.requireUntouched(t)
			output, err = node.system.RunSmartContractCall(qualSP225PublicCall(function, qualSP225Ordinary))
			require.NoError(t, err, name+": "+function)
			require.NotEqual(t, qualSP225Denied, output.ReturnMessage, name+": "+function)
		}
	}
}

type closingERoles struct{}

func (r *closingERoles) IsInterfaceNil() bool                   { return r == nil }
func (r *closingERoles) HasBurnForAllRole([]byte) (bool, error) { return false, nil }

// Closing item of SP2-34: the type guard "not through the installed hook of a
// shard node with DynamicESDTFlag active". Here the node's own hook, its own
// native built-ins and its own flags handler have the flag active: a role leg
// is refused while the shard has no type item for the token; the type leg,
// run by the node's native ESDTSetTokenType, materializes it; the burn
// normalisation and the role leg then apply.
func TestQualClosingETypeGuardThroughTheInstalledHookWithTheDynamicFlag(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	// The harness creates the node's built-ins with a flags handler of its
	// own, without DynamicESDTFlag. The native type built-in is therefore
	// created again here, by its native constructor over the node's store,
	// with that flag's activation on, and put in the node's container in
	// place of the inactive one: the same native code, active.
	inactive, err := n.builtIns.Get(core.ESDTSetTokenType)
	require.NoError(t, err)
	require.False(t, inactive.IsActive())
	active := func() bool { return true }
	settings, err := vmBuiltins.NewESDTGlobalSettingsFunc(n.store, &marshal.GogoProtoMarshalizer{}, false,
		vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, active)
	require.NoError(t, err)
	typeFunction, err := vmBuiltins.NewESDTSetTokenTypeFunc(n.store, settings, &marshal.GogoProtoMarshalizer{}, active)
	require.NoError(t, err)
	require.NoError(t, n.builtIns.Replace(core.ESDTSetTokenType, typeFunction))
	native, err := n.builtIns.Get(core.ESDTSetTokenType)
	require.NoError(t, err)
	require.True(t, native.IsActive(), "the node's type built-in is active")
	require.NoError(t, n.handler.BeginExecution())
	identity := qualA77Identity(t)
	unit, err := n.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
		identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	require.NoError(t, drwaAdminEffectFunctionOf(n.builtIns).SetBindingSource(&qualSP232Binding{}))
	token := []byte(qualSP222Fresh)
	delta := qualSP232Leg(n, nil)
	delta.Function, delta.Arguments = drwa.RegistryDeltaFunctionName, [][]byte{token, make([]byte, 8), make([]byte, 8)}
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())

	// The metachain owners of SP2-32 and SP2-33 over a store of their own.
	hasher := n.pcf.coreData.Hasher()
	metaStore := integrationtests.CreateInMemoryShardAccountsDB()
	system, err := metaStore.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	budgetKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@budget")
	// The budget counting itself and the genesis exempt record planted below
	// (2 records, +49 bytes), as the product's genesis writes them.
	budget := binary.BigEndian.AppendUint64(nil, 2)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(budgetKey)+32+len(core.ProtectedKeyPrefix+"DRWA@scopedAdmission@exempt")+16))
	budget = binary.BigEndian.AppendUint64(budget, 4)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue(budgetKey, budget))
	// Fixture completion (owner decisions 105, 115, 117): the withdrawals' count, which genesis writes beside the budget record at count zero.
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(core.ProtectedKeyPrefix+"DRWA@scopedAdmission@exempt"), make([]byte, 16)))
	require.NoError(t, metaStore.SaveAccount(system))
	_, err = metaStore.Commit()
	require.NoError(t, err)
	limits := drwa.RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 30, NewRecordsPerEpoch: 1000}
	marshaller := n.pcf.coreData.InternalMarshalizer()
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Block: &qualSP232Block{}, Prices: &qualSP232Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Funding: funding, Block: &qualSP232Block{}, Evidence: &qualSP232Evidence{}, Limits: limits,
		RecordBytes: 4096, Shards: 1})
	require.NoError(t, err)
	readiness, err := drwa.NewBurnForAllReadiness(drwa.ArgsBurnForAllReadiness{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Effects: effects, Funding: funding, Roles: &closingERoles{}, Block: &qualSP232Block{},
		Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: limits, RecordBytes: 4096, Shards: 1})
	require.NoError(t, err)
	output := &vmcommon.VMOutput{}
	_, err = readiness.Open(output, drwa.BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.SemiFungibleESDT),
		Origin: hasher.Compute("registration"), Binding: "CURRENT_CEB", Epoch: 2}, 100000)
	require.NoError(t, err)
	transfers := output.OutputAccounts[string(qualSP232System())].OutputTransfers
	require.Len(t, transfers, 2, "the type leg and the burn-normalisation leg of this shard")
	leg := func(transfer vmcommon.OutputTransfer) *vmcommon.ContractCallInput {
		input := qualSP222Call(t, qualSP232System(), transfer)
		input.CurrentTxHash = []byte("leg result hash")
		return input
	}
	typeLeg, unsetLeg := leg(transfers[0]), leg(transfers[1])

	// The role leg of the same token.
	role := []byte(core.ESDTRoleNFTAddQuantity)
	rolesKey := []byte(core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier + qualSP222Fresh)
	granted := append([]byte{0x0a, byte(len(role))}, role...)
	stateHash := func(roles []byte) []byte {
		raw, marshalErr := marshaller.Marshal(batch.New([]byte("DRWA/ADMIN/STATE/candidate1"), identity.Domain(), n.another,
			rolesKey, roles, []byte(core.ProtectedKeyPrefix+core.ESDTNFTLatestNonceIdentifier+qualSP222Fresh), nil))
		require.NoError(t, marshalErr)
		return hasher.Compute(string(raw))
	}
	roleOutput := &vmcommon.VMOutput{}
	_, _, err = effects.Open(roleOutput, drwa.AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: hasher.Compute("role origin"),
		TokenID: token, TokenType: []byte(core.SemiFungibleESDT), Binding: "CURRENT_CEB", Epoch: 2,
		Payload: []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(role)),
		Legs:    []drwa.AdminEffectLeg{{Shard: 0, Target: n.another, Predecessor: stateHash(nil), Result: stateHash(granted)}}}, 100000)
	require.NoError(t, err)
	roleLeg := leg(roleOutput.OutputAccounts[string(qualSP232System())].OutputTransfers[0])

	item := func() []byte {
		account, loadErr := n.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		value, _, _ := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + qualSP222Fresh))
		return value
	}
	roles := func() []byte {
		account, loadErr := n.store.LoadAccount(n.another)
		require.NoError(t, loadErr)
		value, _, _ := account.(state.UserAccountHandler).RetrieveValue(rolesKey)
		return value
	}
	refused := func(label string, input *vmcommon.ContractCallInput) {
		t.Helper()
		before, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		result, callErr := n.hook.ProcessBuiltInFunction(input)
		require.ErrorIs(t, callErr, drwa.ErrTokenTypeNotMaterialized, label)
		require.Nil(t, result, label)
		after, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, before, after, label)
	}

	// Type missing on this node: the dependent legs are refused.
	require.Empty(t, item())
	refused("role leg before the type", roleLeg)
	refused("burn normalisation before the type", unsetLeg)
	require.Empty(t, roles())

	// The type leg, through the hook, by the node's native built-in.
	_, err = n.hook.ProcessBuiltInFunction(typeLeg)
	require.NoError(t, err)
	require.Len(t, item(), 2)
	require.NotZero(t, item()[1], "the node's native built-in wrote the family's type")
	require.Zero(t, item()[0])
	typed := bytes.Clone(item())
	_, err = n.hook.ProcessBuiltInFunction(unsetLeg)
	require.NoError(t, err)
	require.Equal(t, typed, item())
	_, err = n.hook.ProcessBuiltInFunction(roleLeg)
	require.NoError(t, err)
	require.Equal(t, granted, roles())

	// A type of another family in the envelope is refused on the typed shard.
	otherOutput := &vmcommon.VMOutput{}
	_, _, err = effects.Open(otherOutput, drwa.AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: hasher.Compute("other family"),
		TokenID: token, TokenType: []byte(core.MetaESDT), Binding: "CURRENT_CEB", Epoch: 2,
		Payload: []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString([]byte(core.ESDTRoleNFTBurn))),
		Legs:    []drwa.AdminEffectLeg{{Shard: 0, Target: n.another, Predecessor: stateHash(granted), Result: stateHash(granted)}}}, 100000)
	require.NoError(t, err)
	refused("envelope of another family", leg(otherOutput.OutputAccounts[string(qualSP232System())].OutputTransfers[0]))
}
