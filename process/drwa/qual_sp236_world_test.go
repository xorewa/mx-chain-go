package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-36 on the creator's shard. The shard is the supply world of SP2-35: a
// real account store with the real supply and position records of the token,
// the real pinned built-ins and the protected supply route. Over the same
// store stand the destination of protected admin legs (SP2-32) and the
// supply-origin owner of this row. The metachain origin is SP2-32's world: the
// legs are the transfers its AdminEffects owner produced.
//
// Fixtures, because another row owns their production form: the header, CEB
// and authorization providers of the supply route, the shard's binding source
// and the classifier (the token is regulated here), and the prices.

type sp236Regulated struct{ err error }

func (c *sp236Regulated) ClassifyToken([]byte) (bool, error) { return c.err == nil, c.err }
func (c *sp236Regulated) IsInterfaceNil() bool               { return c == nil }

var sp236TypeNames = map[core.ESDTType]string{core.NonFungibleV2: core.NonFungibleESDTv2, core.DynamicNFT: core.DynamicNFTESDT,
	core.SemiFungible: core.SemiFungibleESDT, core.MetaFungible: core.MetaESDT, core.DynamicSFT: core.DynamicSFTESDT,
	core.DynamicMeta: core.DynamicMetaESDT}

type sp236World struct {
	*sp235World
	meta       *sp232World
	shard      uint32
	function   *AdminEffectFunction
	supply     *SupplyOriginOwner
	binding    *sp232Binding
	classifier *sp236Regulated
	successor  []byte
	deliveries int
}

func sp236New(t *testing.T, family core.ESDTType) *sp236World {
	t.Helper()
	w := &sp236World{sp235World: sp235Open(t, family), meta: sp232New(t), classifier: &sp236Regulated{},
		binding: &sp232Binding{held: map[string]struct{}{sp232Context("CURRENT_CEB", 2, nil, nil, nil): {}}}}
	w.successor = w.holder()
	w.shard = w.args.ShardCoordinator.SelfId()
	require.Equal(t, w.shard, w.args.ShardCoordinator.ComputeId(w.successor))
	w.install()
	return w
}

// install builds the destination and the supply-origin owner over the store
// in use, as a node does at construction.
func (w *sp236World) install() {
	w.t.Helper()
	var err error
	w.supply, err = NewSupplyOriginOwner(ArgsSupplyOriginOwner{Accounts: w.db, Marshaller: w.args.Marshalizer, Hasher: w.meta.meta.hasher,
		Shard: w.shard, ShardOf: w.args.ShardCoordinator.ComputeId, RecordBytes: 4096, AmountBytes: w.reader.records.maxAmountBytes})
	require.NoError(w.t, err)
	w.function = w.destination(w.db, w.supply)
}

// destination builds a destination over the given view of the store, with the
// given supply-origin owner (nil: none installed).
func (w *sp236World) destination(accounts state.AccountsAdapter, supply AdminEffectSupplyOrigin) *AdminEffectFunction {
	w.t.Helper()
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
	require.NoError(w.t, err)
	require.NoError(w.t, creator.CreateBuiltInFunctionContainer())
	function, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: accounts, Marshaller: w.args.Marshalizer,
		Hasher: w.meta.meta.hasher, Classifier: w.classifier, BuiltIns: creator.BuiltInFunctionContainer(), Shard: w.shard,
		ShardOf: w.args.ShardCoordinator.ComputeId, Domain: func() []byte { return sp232Domain }, RecordBytes: 4096})
	require.NoError(w.t, err)
	require.NoError(w.t, function.SetBindingSource(w.binding))
	if supply != nil {
		require.NoError(w.t, function.SetSupplyOrigin(supply))
	}
	return function
}

// through runs work with another destination in place.
func (w *sp236World) through(function *AdminEffectFunction, work func()) {
	installed := w.function
	w.function = function
	defer func() { w.function = installed }()
	work()
}

func (w *sp236World) item(address, key []byte) []byte {
	w.t.Helper()
	account, err := w.db.LoadAccount(address)
	require.NoError(w.t, err)
	value, err := shardRegistryValue(account.(vmcommon.UserAccountHandler), key)
	require.NoError(w.t, err)
	return bytes.Clone(value)
}

func (w *sp236World) rolesKey() []byte { return append([]byte(adminRolesKeyPrefix), w.token...) }
func (w *sp236World) nonceKey() []byte { return append([]byte(adminNonceKeyPrefix), w.token...) }

func (w *sp236World) rolesOf(address []byte) []string {
	w.t.Helper()
	raw := w.item(address, w.rolesKey())
	if len(raw) == 0 {
		return nil
	}
	roles := &esdt.ESDTRoles{}
	require.NoError(w.t, w.args.Marshalizer.Unmarshal(roles, raw))
	var names []string
	for _, role := range roles.Roles {
		names = append(names, string(role))
	}
	return names
}

func (w *sp236World) supplyRecord() []byte {
	w.t.Helper()
	key, _ := qualSetupKeys()
	return w.read(w.t, key)
}

// sp236RolesItem is the native role item, written independently of the
// product: the protobuf of repeated bytes.
func sp236RolesItem(roles ...string) []byte {
	var fields [][]byte
	for _, role := range roles {
		fields = append(fields, []byte(role))
	}
	if len(fields) == 0 {
		return nil
	}
	return qualRecordFrame(fields...)
}

// state is the independently computed state hash of the creator-transfer
// locus: the tag, the domain, then for the creator and the successor the role
// item and the latest-nonce item under their keys, then the supply record
// under its key.
func (w *sp236World) state(creator []byte, creatorRoles []string, creatorNonce []byte, successor []byte, successorRoles []string,
	successorNonce, record []byte) []byte {
	key, _ := qualSetupKeys()
	return w.meta.stateHash(creator, w.rolesKey(), sp236RolesItem(creatorRoles...), w.nonceKey(), creatorNonce,
		successor, w.rolesKey(), sp236RolesItem(successorRoles...), w.nonceKey(), successorNonce, key, record)
}

// handover is the request of the creator replacement from creator to
// successor, with the predecessor and result states computed from what the
// test knows: the roles other than the create role stay with the creator, the
// latest nonce moves, and in the supply record exactly the origin changes.
func (w *sp236World) handover(creator, successor []byte, origin string) AdminEffectRequest {
	w.t.Helper()
	others := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity}
	counter := w.item(creator, w.nonceKey())
	record := w.supplyRecord()
	require.Equal(w.t, 1, bytes.Count(record, creator), "the origin is in the record once")
	after := bytes.Replace(record, creator, successor, 1)
	return AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: w.meta.hash(origin), TokenID: bytes.Clone(w.token),
		TokenType: []byte(sp236TypeNames[w.family]), Binding: "CURRENT_CEB", Epoch: 2,
		Payload: sp232Payload(core.BuiltInFunctionESDTNFTCreateRoleTransfer, w.token, successor),
		Legs: []AdminEffectLeg{{Shard: w.shard, Target: creator,
			Predecessor: w.state(creator, append([]string{core.ESDTRoleNFTCreate}, others...), counter, successor, nil, nil, record),
			Result:      w.state(creator, others, nil, successor, []string{core.ESDTRoleNFTCreate}, counter, after)}}}
}

// deliver runs one leg on the shard as the result processor does, inside the
// block's containment owner; a failed call reverts everything it wrote.
func (w *sp236World) deliver(transfer vmcommon.OutputTransfer) (*vmcommon.VMOutput, error) {
	w.t.Helper()
	w.deliveries++
	return w.call(sp232Input(w.t, registryDeltaSystemAddress(w.shard), transfer, "leg result hash"))
}

func (w *sp236World) call(input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	w.t.Helper()
	var output *vmcommon.VMOutput
	err := w.owner.Execute(func() (*vmcommon.VMOutput, error) {
		var callErr error
		output, callErr = w.function.ProcessBuiltinFunction(nil, nil, input)
		return output, callErr
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// refusedLeg requires an error and no state.
func (w *sp236World) refusedLeg(label string, transfer vmcommon.OutputTransfer) error {
	w.t.Helper()
	return w.unchanged(label, func() error { _, err := w.deliver(transfer); return err })
}

// become makes address the supply origin the CEB fixture names and the test's
// caller, as the binding in force after the replacement does.
func (w *sp236World) become(address []byte) {
	w.setup.h.fields.supplyOrigin = bytes.Clone(address)
	w.origin = bytes.Clone(address)
}

// plant writes one native item of an account directly.
func (w *sp236World) plant(address, key, value []byte) {
	w.t.Helper()
	account, err := w.db.LoadAccount(address)
	require.NoError(w.t, err)
	require.NoError(w.t, account.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(key, value))
	require.NoError(w.t, w.db.SaveAccount(account))
}

// sp236ReadFault is a view of the store in which reading one item of one
// account fails with an error that is not the database predicate: the failure
// the native latest-nonce read takes for "no nonce yet".
type sp236ReadFault struct {
	state.AccountsAdapter
	address, key []byte
	hits         int
}

type sp236FaultAccount struct {
	sp232Account
	view *sp236ReadFault
}

type sp236FaultData struct {
	vmcommon.AccountDataHandler
	view *sp236ReadFault
}

func (d *sp236FaultData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, d.view.key) {
		d.view.hits++
		return nil, 0, errSP232
	}
	return d.AccountDataHandler.RetrieveValue(key)
}

func (a *sp236FaultAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp236FaultData{a.sp232Account.AccountDataHandler(), a.view}
}

func (v *sp236ReadFault) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := v.AccountsAdapter.LoadAccount(address)
	if err != nil || !bytes.Equal(address, v.address) {
		return account, err
	}
	return &sp236FaultAccount{account.(sp232Account), v}, nil
}

func (v *sp236ReadFault) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp236FaultAccount); ok {
		account = wrapped.sp232Account
	}
	return v.AccountsAdapter.SaveAccount(account)
}

// sp236Supply is a supply-origin owner whose replacement fails after the
// native transfer ran.
type sp236Supply struct {
	AdminEffectSupplyOrigin
	replaceErr error
	replaced   int
}

func (s *sp236Supply) ReplaceSupplyOrigin(tokenID, current, successor []byte) error {
	s.replaced++
	if s.replaceErr != nil {
		return s.replaceErr
	}
	return s.AdminEffectSupplyOrigin.ReplaceSupplyOrigin(tokenID, current, successor)
}
