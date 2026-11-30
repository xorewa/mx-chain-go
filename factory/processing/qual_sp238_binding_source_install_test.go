package processing

import (
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

type qualSP238NoBurnRole struct{}

func (*qualSP238NoBurnRole) IsInterfaceNil() bool                   { return false }
func (*qualSP238NoBurnRole) HasBurnForAllRole([]byte) (bool, error) { return false, nil }

// SP2-38, SP2-32's carry "the shard's local binding source": a shard node
// built by the factory, with NO test binding source installed, admits the
// real readiness legs of a registration — opened by the real readiness and
// admin-effect owners with the genesis binding (PREPARED_CEB, epoch 1; owner
// decision 33.1 A) — through its installed hook, and applies them; the same
// node refuses a leg of the same token under the current CEB, for which no
// source exists on this line.
func TestQualSP238FactoryShardAdmitsReadinessLegsWithItsOwnBindingSource(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	require.NoError(t, n.handler.BeginExecution())
	identity := qualA77Identity(t)
	unit, err := n.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
		identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	function := drwaAdminEffectFunctionOf(n.builtIns)
	require.NotNil(t, function)
	// The factory installed the registration's source: its slot is taken.
	require.ErrorIs(t, function.SetGenesisBindingSource(&qualSP232Binding{}), drwa.ErrInvalidAdminEffect)

	token := []byte(qualSP222Fresh)
	delta := qualSP232Leg(n, nil)
	delta.Function, delta.Arguments = drwa.RegistryDeltaFunctionName, [][]byte{token, make([]byte, 8), make([]byte, 8)}
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())

	marshaller, hasher := n.pcf.coreData.InternalMarshalizer(), n.pcf.coreData.Hasher()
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
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Block: &qualSP232Block{}, Prices: &qualSP232Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Funding: funding, Block: &qualSP232Block{}, Evidence: &qualSP232Evidence{}, Limits: limits,
		RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	readiness, err := drwa.NewBurnForAllReadiness(drwa.ArgsBurnForAllReadiness{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Effects: effects, Funding: funding, Roles: &qualSP238NoBurnRole{}, Block: &qualSP232Block{},
		Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	output := &vmcommon.VMOutput{}
	_, err = readiness.Open(output, drwa.BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.SemiFungibleESDT),
		Origin: hasher.Compute("registration"), Binding: "PREPARED_CEB", Epoch: 1}, 1<<30)
	require.NoError(t, err)
	transfers := output.OutputAccounts[string(qualSP232System())].OutputTransfers
	require.Len(t, transfers, 2, "this shard's leg of the type effect and of the burn-normalisation effect")

	for i, transfer := range transfers {
		leg := qualSP222Call(t, qualSP232System(), transfer)
		leg.CurrentTxHash = []byte{byte('a' + i)}
		result, callErr := n.hook.ProcessBuiltInFunction(leg)
		require.NoError(t, callErr, "leg %d", i)
		require.Equal(t, vmcommon.Ok, result.ReturnCode, "leg %d", i)
	}
	// The token's item on this shard: typed, the burn-for-all bit clear.
	account, err := n.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	item, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + qualSP222Fresh))
	require.NoError(t, err)
	require.Len(t, item, 2)
	require.Zero(t, item[0]&4, "no burn-for-all on this shard")
	require.NotZero(t, item[1], "the type is materialised")

	// A leg of the same token under the current CEB: no source, refused.
	other := &vmcommon.VMOutput{}
	_, _, err = effects.Open(other, drwa.AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: hasher.Compute("later"),
		TokenID: token, TokenType: []byte(core.SemiFungibleESDT), Binding: "CURRENT_CEB", Epoch: 2,
		Payload: []byte(vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll + "@" + hexOf(token)),
		Legs:    []drwa.AdminEffectLeg{{Shard: 0, Target: core.SystemAccountAddress, Predecessor: hasher.Compute("p"), Result: hasher.Compute("r")}}}, 1<<30)
	require.NoError(t, err)
	current := qualSP222Call(t, qualSP232System(), other.OutputAccounts[string(qualSP232System())].OutputTransfers[0])
	current.CurrentTxHash = []byte("current")
	_, err = n.hook.ProcessBuiltInFunction(current)
	require.ErrorIs(t, err, drwa.ErrInvalidAdminEffect)
}

func hexOf(value []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(value))
	for _, b := range value {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

// What happens on a factory-built shard with a type leg the registration's
// binding source cannot judge (it has no CEB before activation): a name that
// is no family, and a second leg of another family after the type is
// materialised. Measured through the installed hook; the second result is a
// recorded limit of the row (owner's decision table, D-K), pinned here so
// that a change of it is seen.
func TestQualSP238FactoryShardTypeLegOfNoFamilyAndOfASecondFamily(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	require.NoError(t, n.handler.BeginExecution())
	identity := qualA77Identity(t)
	unit, err := n.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
		identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	token := []byte(qualSP222Fresh)
	delta := qualSP232Leg(n, nil)
	delta.Function, delta.Arguments = drwa.RegistryDeltaFunctionName, [][]byte{token, make([]byte, 8), make([]byte, 8)}
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())

	marshaller, hasher := n.pcf.coreData.InternalMarshalizer(), n.pcf.coreData.Hasher()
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
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Block: &qualSP232Block{}, Prices: &qualSP232Prices{}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Funding: funding, Block: &qualSP232Block{}, Evidence: &qualSP232Evidence{}, Limits: limits,
		RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	itemKey := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + qualSP222Fresh)
	item := func() []byte {
		account, loadErr := n.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		value, _, _ := account.(state.UserAccountHandler).RetrieveValue(itemKey)
		return value
	}
	stateOf := func(value []byte) []byte {
		raw, marshalErr := marshaller.Marshal(batch.New([]byte("DRWA/ADMIN/STATE/candidate1"), identity.Domain(), core.SystemAccountAddress, itemKey, value))
		require.NoError(t, marshalErr)
		return hasher.Compute(string(raw))
	}
	typeLeg := func(origin string, family []byte, predecessor, result []byte) (*vmcommon.ContractCallInput, error) {
		output := &vmcommon.VMOutput{}
		_, _, openErr := effects.Open(output, drwa.AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: hasher.Compute(origin),
			TokenID: token, TokenType: family, Binding: "PREPARED_CEB", Epoch: 1,
			Payload: []byte(core.ESDTSetTokenType + "@" + hexOf(token) + "@" + hexOf(family)),
			Legs:    []drwa.AdminEffectLeg{{Shard: 0, Target: core.SystemAccountAddress, Predecessor: predecessor, Result: result}}}, 1<<30)
		if openErr != nil {
			return nil, openErr
		}
		leg := qualSP222Call(t, qualSP232System(), output.OutputAccounts[string(qualSP232System())].OutputTransfers[0])
		leg.CurrentTxHash = []byte(origin)
		return leg, nil
	}
	require.Empty(t, item())

	// 1. A name that is no family: the metachain's admin-effect origin does
	// not open such an effect at all, so no such leg reaches a shard from
	// the product's origin.
	_, err = typeLeg("no family", []byte("NotAFamily"), stateOf(nil), stateOf([]byte{0, 0}))
	require.ErrorIs(t, err, drwa.ErrInvalidAdminEffect)
	var result *vmcommon.VMOutput

	// 2. The type of one family, materialised by the registration's real
	// readiness legs; then a second effect's type leg of ANOTHER family,
	// naming the genesis binding, with the shard's present item as its
	// predecessor.
	readiness, err := drwa.NewBurnForAllReadiness(drwa.ArgsBurnForAllReadiness{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Effects: effects, Funding: funding, Roles: &qualSP238NoBurnRole{}, Block: &qualSP232Block{},
		Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	output := &vmcommon.VMOutput{}
	_, err = readiness.Open(output, drwa.BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.SemiFungibleESDT),
		Origin: hasher.Compute("registration"), Binding: "PREPARED_CEB", Epoch: 1}, 1<<30)
	require.NoError(t, err)
	for i, transfer := range output.OutputAccounts[string(qualSP232System())].OutputTransfers {
		leg := qualSP222Call(t, qualSP232System(), transfer)
		leg.CurrentTxHash = []byte{byte('a' + i)}
		result, err = n.hook.ProcessBuiltInFunction(leg)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, result.ReturnCode)
	}
	materialised := item()
	require.Len(t, materialised, 2)
	sft, err := core.ConvertESDTTypeToUint32(core.SemiFungibleESDT)
	require.NoError(t, err)
	meta, err := core.ConvertESDTTypeToUint32(core.MetaESDT)
	require.NoError(t, err)
	t.Logf("SP2-38_TYPE materialised item=%x (SFT type %d, Meta type %d)", materialised, sft, meta)
	second, err := typeLeg("second", []byte(core.MetaESDT), stateOf(materialised), stateOf([]byte{materialised[0], byte(meta)}))
	require.NoError(t, err)
	result, err = n.hook.ProcessBuiltInFunction(second)
	t.Logf("SP2-38_TYPE second family: err=%v code=%v item=%x", err, codeOf(result), item())
	// MEASURED, and pinned as today's behaviour, not as a requirement: the
	// shard ACCEPTS the second leg and the materialised type is overwritten.
	// The registration's binding source does not decide the family or a
	// prior application (NOTES D-K, limits 1 and 2), and the native type
	// function sets whatever valid family it is given. No product path
	// emits such a leg: the only producer is the readiness driver, once per
	// token, with the family of the node's own record. What catches a wrong
	// type afterwards is the shard's own bootstrap state check
	// (ErrTokenTypeNotMaterialized: the item must be the intent's family).
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	require.Equal(t, []byte{materialised[0], byte(meta)}, item(), "the second family replaced the first")
	require.NotEqual(t, materialised, item())
}

func codeOf(output *vmcommon.VMOutput) string {
	if output == nil {
		return "nil"
	}
	return output.ReturnCode.String()
}
