package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// C7 activation and the D1 preimage are labelled test inputs. The role record,
// carrier, receiving role item, role history and terminal inventory are all
// written/read through their installed native owners.
type x55C2JNativeAdmin struct {
	owner      *AdminEffects
	transfer   vmcommon.OutputTransfer
	effectID   []byte
	appliedKey []byte
}

func x55C2JOpenNativeAdmin(t *testing.T, o *sp238SOps, role []byte) *x55C2JNativeAdmin {
	t.Helper()
	w, token := o.m, o.i.token
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: o.accounts, Marshaller: w.origin.codec.marshaller,
		Hasher: w.meta.hasher, Block: w.meta.block, Prices: &sp232Prices{price: sp232Price()},
		Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	owner, err := NewAdminEffects(ArgsAdminEffects{Accounts: o.accounts, Marshaller: w.origin.codec.marshaller,
		Hasher: w.meta.hasher, Domain: func() []byte { return []byte(sp238Domain) }, Funding: funding,
		Block: w.meta.block, Evidence: w.host, Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	require.NoError(t, owner.SetOpenEffects(o.effects))
	// This existing setup fixture initialized OpenEffects before it had the
	// admin owner. The installed history owner writes its own protected head;
	// the production registration installer binds before initialization.
	require.NoError(t, owner.initializeHistory(token))
	target := w.ceb.body.supplyOrigin
	shard := sp238SCoordinator(t, core.MetachainShardId).ComputeId(target)
	stateHash := func(roles []byte) []byte {
		return w.meta.hasher.Compute(string(qualRecordFrame([]byte("DRWA/ADMIN/STATE/candidate1"),
			[]byte(sp238Domain), target, append([]byte(adminRolesKeyPrefix), token...), roles,
			append([]byte(adminNonceKeyPrefix), token...), nil)))
	}
	request := AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: sp226Hash([]byte("SYNTHETIC-C2J-U02-ROLE")),
		TokenID: token, TokenType: []byte(core.ESDTType(w.ceb.body.tokenType).String()), Binding: "CURRENT_CEB", Epoch: 1,
		Payload: sp232Payload(core.BuiltInFunctionSetESDTRole, token, role),
		Legs: []AdminEffectLeg{{Shard: shard, Target: target, Predecessor: stateHash(nil),
			Result: stateHash(sp232Roles(string(role)))}},
	}
	native := qualSystemSCNative(t, o.accounts, o.i.w.candidate)
	native.context.SetSCAddress(core.ESDTSCAddress)
	contract, ok := native.contract.(vm.DRWASelectedRoleContract)
	require.True(t, ok)
	action := &x55RoleAction{available: 1000000, request: request} // TEST-ONLY action response; positive admission remains closed.
	caller, err := NewNativeSelectedRoleCaller(o.i.w.candidate.ingress, w.origin, owner, contract, action,
		sp238SCoordinator(t, core.MetachainShardId))
	require.NoError(t, err)
	header, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	candidate := o.i.w.candidate
	var output *vmcommon.VMOutput
	err = candidate.writer.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		call := LeaseOperationCall{Input: &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallerAddr: o.i.ctx.issuer, CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasProvided: 1000000,
		}, RecipientAddr: bytes.Clone(core.ESDTSCAddress)}, Operation: op, Context: header,
			Accounts: o.accounts, Boundary: candidate.writer.boundary, Headers: o.i.w.hook, candidate: candidate}
		var inner error
		output, inner = caller.Grant(call, token, target, role)
		return nil, inner
	})
	require.NoError(t, err)
	require.Equal(t, 1, action.called)
	transfers := sp232Transfers(output)
	require.Len(t, transfers, 1)
	carrier, err := owner.carrier()
	require.NoError(t, err)
	_, arguments, err := parsers.NewCallArgsParser().ParseData(string(transfers[0].Data))
	require.NoError(t, err)
	envelope, err := carrier.decode(arguments[0])
	require.NoError(t, err)
	key, err := carrier.appliedKey(envelope.effectID, envelope.legID)
	require.NoError(t, err)
	return &x55C2JNativeAdmin{owner: owner, transfer: transfers[0], effectID: envelope.effectID, appliedKey: key}
}

func x55C2JNativeBuiltIns(t *testing.T, o *sp238SOps, s *sp238SSetupShard) vmcommon.BuiltInFunctionContainer {
	t.Helper()
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(s.node.store, s.node.coord, o.m.ceb.body.supplyOrigin))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	return creator.BuiltInFunctionContainer()
}

func x55C2JMaterializeType(t *testing.T, o *sp238SOps, s *sp238SSetupShard) {
	t.Helper()
	// Registration's selected type is materialized by the native built-in.
	// Its canonical registration carrier is outside this U02 case; only that
	// input is test-orchestrated, and no type item is planted in the store.
	builtIns := x55C2JNativeBuiltIns(t, o, s)
	typeSet, err := builtIns.Get(core.ESDTSetTokenType)
	require.NoError(t, err)
	_, err = typeSet.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0),
		Arguments: [][]byte{o.i.token, []byte(core.ESDTType(o.m.ceb.body.tokenType).String())}},
		RecipientAddr: core.SystemAccountAddress, Function: core.ESDTSetTokenType})
	require.NoError(t, err)
}

func x55C2JApplyNativeAdmin(t *testing.T, o *sp238SOps, s *sp238SSetupShard, setup *SetupShard,
	role []byte, effect *x55C2JNativeAdmin) {
	t.Helper()
	token := o.i.token
	if s.node.shard != s.node.coord.ComputeId(o.m.ceb.body.supplyOrigin) {
		return
	}
	builtIns := x55C2JNativeBuiltIns(t, o, s)
	function, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: s.node.store,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: o.m.meta.hasher, Classifier: s.registry,
		BuiltIns: builtIns, Shard: s.node.shard, ShardOf: s.node.coord.ComputeId,
		Domain: func() []byte { return []byte(sp238Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	binding, err := NewCurrentSetupRoleBinding(setup)
	require.NoError(t, err)
	require.NoError(t, function.SetBindingSource(binding))
	require.NoError(t, function.SetSetupRoleInventory(s.roleIndex))
	require.NoError(t, function.SetSealGate(s.sealOwner(setup)))
	output, err := function.ProcessBuiltinFunction(nil, nil,
		sp232Input(t, registryDeltaSystemAddress(s.node.shard), effect.transfer, "SYNTHETIC-C2J-U02-ROLE-RESULT"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	account, err := s.node.store.LoadAccount(o.m.ceb.body.supplyOrigin)
	require.NoError(t, err)
	roles, err := shardRegistryValue(account.(vmcommon.UserAccountHandler), append([]byte(adminRolesKeyPrefix), token...))
	require.NoError(t, err)
	require.Equal(t, sp232Roles(string(role)), roles)
	_, holders, err := s.roleIndex.read(token)
	require.NoError(t, err)
	require.Equal(t, [][]byte{o.m.ceb.body.supplyOrigin}, holders)
}
