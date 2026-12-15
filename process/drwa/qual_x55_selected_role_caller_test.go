package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

type x55RoleAction struct {
	called    int
	request   AdminEffectRequest
	available uint64
}

func (a *x55RoleAction) IsInterfaceNil() bool { return a == nil }
func (a *x55RoleAction) SelectRoleGrant(LeaseOperationCall, []byte, []byte, []byte, []byte) (AdminEffectRequest, uint64, error) {
	a.called++
	if a.available != 0 {
		return a.request, a.available, nil
	}
	return AdminEffectRequest{}, 0, ErrSelectedRole
}

type x55RoleContract struct {
	called int
	store  state.AccountsAdapter
	fail   error
}

func (c *x55RoleContract) DRWAAccountStore() state.AccountsAdapter { return c.store }
func (c *x55RoleContract) IsInterfaceNil() bool                    { return c == nil }

func (c *x55RoleContract) ApplyDRWASelectedRole(vm.DRWAManagerMutationContext, []byte, []byte, []byte) error {
	c.called++
	return c.fail
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A current CEB listing has no effect until an authenticated action exists;
// a foreign role or address is refused before either the action or native
// ESDT contract can be entered.
func TestX55SelectedRoleCallerRefusesUnadmittedAndForeignGrant(t *testing.T) {
	var role, family []byte
	o := sp238SOpsNew(t, func(b *cebBody) {
		family = []byte(core.ESDTType(b.tokenType).String())
		role = []byte(core.ESDTRoleLocalMint)
		if string(family) != core.FungibleESDT {
			role = []byte(core.ESDTRoleNFTCreate)
		}
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(role): {b.supplyOrigin}}, string(role))
		b.expectedTokenAdminStateHash = bytes.Repeat([]byte{7}, 32) // TEST-ONLY D1 parameter; never used as admission.
	})
	// This test's synthetic funding schedule includes the installed AdminEffect
	// class; the setup-only fixture funding has no price for it.
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: o.accounts, Marshaller: o.m.origin.codec.marshaller,
		Hasher: o.m.origin.codec.hasher, Block: o.m.origin.args.Funding.args.Block,
		Prices: &sp232Prices{price: sp232Price()}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	owner, err := NewAdminEffects(ArgsAdminEffects{Accounts: o.accounts, Marshaller: o.m.origin.codec.marshaller,
		Hasher: o.m.origin.codec.hasher, Domain: func() []byte { return []byte(sp238Domain) },
		Funding: funding, Block: o.m.origin.args.Funding.args.Block,
		Evidence: o.m.origin.args.Host, Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	require.NoError(t, owner.SetOpenEffects(o.effects))
	contract := &x55RoleContract{store: o.accounts}
	closed, err := NewNativeSelectedRoleCaller(o.i.w.candidate.ingress, o.m.origin, owner, contract, nil,
		sp238SCoordinator(t, core.MetachainShardId))
	require.NoError(t, err)
	action := &x55RoleAction{}
	selected, err := NewNativeSelectedRoleCaller(o.i.w.candidate.ingress, o.m.origin, owner, contract, action,
		sp238SCoordinator(t, core.MetachainShardId))
	require.NoError(t, err)
	_, err = NewNativeSelectedRoleCaller(o.i.w.candidate.ingress, o.m.origin, owner,
		&x55RoleContract{}, action, sp238SCoordinator(t, core.MetachainShardId))
	require.ErrorIs(t, err, ErrSelectedRole, "a contract over another account store cannot join the carrier journal")
	context, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	candidate := o.i.w.candidate
	call := LeaseOperationCall{Input: &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: o.i.ctx.issuer, CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasProvided: 1000,
	}, RecipientAddr: bytes.Clone(core.ESDTSCAddress)}, Context: context, Accounts: o.accounts,
		Boundary: candidate.writer.boundary, Headers: o.i.w.hook, candidate: candidate}
	grant := func(c *NativeSelectedRoleCaller, target, requestedRole []byte) {
		t.Helper()
		root, journal := qualSP224State(t, o.accounts)
		err = candidate.writer.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			call.Operation = op
			output, inner := c.Grant(call, o.i.token, target, requestedRole)
			require.Nil(t, output)
			return nil, inner
		})
		require.ErrorIs(t, err, ErrSelectedRole)
		after, afterJournal := qualSP224State(t, o.accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	grant(closed, o.m.ceb.body.supplyOrigin, role)
	// A selected action cannot stand in for the native registration lease.
	call.candidate = nil
	grant(selected, o.m.ceb.body.supplyOrigin, role)
	call.candidate = candidate
	call.Input.CallValue = big.NewInt(1)
	grant(selected, o.m.ceb.body.supplyOrigin, role)
	call.Input.CallValue = big.NewInt(0)
	headers := call.Headers
	call.Headers = nil
	grant(selected, o.m.ceb.body.supplyOrigin, role)
	call.Headers = headers
	refuseWithout := func(key []byte) {
		t.Helper()
		snapshot := o.accounts.JournalLen()
		sp238Put(t, o.accounts, key, nil)
		grant(selected, o.m.ceb.body.supplyOrigin, role)
		require.NoError(t, o.accounts.RevertToSnapshot(snapshot))
	}
	sealKey, err := lifecycleSealKey(o.m.origin.codec, o.i.token)
	require.NoError(t, err)
	refuseWithout(sealKey)
	bodyIdentity, err := o.m.origin.codec.frame(o.i.token, binary.BigEndian.AppendUint64(nil, 1))
	require.NoError(t, err)
	refuseWithout(append([]byte(currentLocalBodyPrefix), bodyIdentity...))
	grant(selected, bytes.Repeat([]byte{8}, 32), role)
	grant(selected, o.m.ceb.body.supplyOrigin, []byte(core.ESDTRoleTransfer))
	grant(selected, o.m.ceb.body.supplyOrigin, []byte(core.ESDTRoleNFTUpdateAttributes))
	require.Zero(t, action.called)
	require.Zero(t, contract.called)
	target := o.m.ceb.body.supplyOrigin
	shard := sp238SCoordinator(t, core.MetachainShardId).ComputeId(target)
	action.available = 1000
	action.request = AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", TokenID: o.i.token, TokenType: family,
		Binding: "CURRENT_CEB", Epoch: 1,
		Payload: []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(o.i.token) + "@" + hex.EncodeToString(role)),
		Legs:    []AdminEffectLeg{{Shard: (shard + 1) % 3, Target: target}}}
	grant(selected, target, role)
	action.request.Legs[0].Shard = shard
	action.request.Payload = []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(o.i.token) + "@" +
		hex.EncodeToString([]byte(core.ESDTRoleLocalBurn)))
	grant(selected, target, role)
	require.Equal(t, 2, action.called)
	require.Zero(t, contract.called)
	action.request.Payload = []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(o.i.token) + "@" + hex.EncodeToString(role))
	contract.fail = ErrSetupAdminState
	grant(selected, target, role)
	require.ErrorIs(t, err, ErrSetupAdminState)
	require.Equal(t, 1, contract.called)
	mutation := &selectedRoleMutation{token: o.i.token, target: target, role: role,
		effects: owner, output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRefund: big.NewInt(0)}}
	arguments := [][]byte{o.i.token, target, role}
	require.ErrorIs(t, mutation.VerifyManagerMutation(o.i.token, bytes.Repeat([]byte{4}, 32),
		"setSpecialRole", arguments), ErrSelectedRole)
	require.ErrorIs(t, mutation.CarryManagerEffect(o.i.token, "unSetSpecialRole", arguments), ErrSelectedRole)
	root, journal := qualSP224State(t, o.accounts)
	require.ErrorIs(t, mutation.CarryManagerEffect(o.i.token, "setSpecialRole", arguments), ErrInvalidAdminEffect)
	after, afterJournal := qualSP224State(t, o.accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The action response is TEST-ONLY: no certificate or positive transaction
// admission is claimed. The ESDT contract, role storage and admin-effect
// origin are the installed native owners over one account store.
func TestX55SelectedRoleNativeRecordAndCarrierReadback(t *testing.T) {
	var role, family []byte
	o := sp238SOpsNew(t, func(b *cebBody) {
		family = []byte(core.ESDTType(b.tokenType).String())
		b.supplyOrigin, b.supplyOriginShard = sp232Holder(1, 7), 1
		role = []byte(core.ESDTRoleLocalMint)
		if string(family) != core.FungibleESDT {
			role = []byte(core.ESDTRoleNFTCreate)
		}
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{string(role): {b.supplyOrigin}}, string(role))
		// TEST-ONLY D1 preimage parameter until X38's installed producer lands.
		record := vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: family,
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: string(family) != core.FungibleESDT,
			Roles: []vm.DRWATokenRoleHolder{{Address: b.supplyOrigin, Roles: [][]byte{role}}}}
		b.expectedTokenAdminStateHash = sp238AdminHash(b.token, 1, record.Owner, string(family),
			tokenAdminFlags(record), b.tokenAdminRoleBindings, 3)
	})
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: o.accounts, Marshaller: o.m.origin.codec.marshaller,
		Hasher: o.m.origin.codec.hasher, Block: o.m.origin.args.Funding.args.Block,
		Prices: &sp232Prices{price: sp232Price()}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	owner, err := NewAdminEffects(ArgsAdminEffects{Accounts: o.accounts, Marshaller: o.m.origin.codec.marshaller,
		Hasher: o.m.origin.codec.hasher, Domain: func() []byte { return []byte(sp238Domain) },
		Funding: funding, Block: o.m.origin.args.Funding.args.Block,
		Evidence: o.m.origin.args.Host, Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	require.NoError(t, owner.SetOpenEffects(o.effects))
	require.NoError(t, owner.initializeHistory(o.i.token))
	countBefore, _, err := o.effects.OpenEffects(o.i.token)
	require.NoError(t, err)
	require.Zero(t, countBefore)
	beforeAccount, err := o.m.origin.codec.state.systemAccount()
	require.NoError(t, err)
	_, phase, _, err := lifecycleSealRead(o.m.origin.codec, beforeAccount, o.i.token)
	require.NoError(t, err)
	require.Equal(t, "SETUP", phase)
	require.Nil(t, o.effects.preSealOrigin)
	target := o.m.ceb.body.supplyOrigin
	shard := sp238SCoordinator(t, core.MetachainShardId).ComputeId(target)
	// The receiving member and role-history inception are written by the
	// native registry delta. Only C7's activation replica is a TEST-ONLY input.
	oldToken := sp232Token
	sp232Token = string(o.i.token)
	defer func() { sp232Token = oldToken }()
	receiver := sp232ShardNew(t, shard, true)
	receiver.domain = []byte(sp238Domain)
	gate := sp238Gate(t, receiver.store)
	qualRecordPut(t, receiver.store, append([]byte(registrationActivationPrefix), o.i.token...),
		qualRecordFrame(o.i.token, o.i.ctx.intentID, []byte("Active"), sp226Hash([]byte("SYNTHETIC-X55-READINESS"))))
	qualRecordPut(t, receiver.store, sp238SLifecycleKey(string(o.i.token)), sp238SLifecycle(string(o.i.token), 1, "SETUP"))
	o.m.ceb.install(t, gate, -1)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: receiver.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: o.m.origin.codec.hasher, Coordinator: sp238SCoordinator(t, shard), RecordBytes: 4096,
		AmountBytes: 32, Dependencies: gate, Effects: sp238SEffects2(t, receiver.store)})
	require.NoError(t, err)
	binding, err := NewCurrentSetupRoleBinding(setup)
	require.NoError(t, err)
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: receiver.store,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: o.m.origin.codec.hasher, Classifier: receiver.registry,
		BuiltIns: receiver.builtIns, Shard: shard, ShardOf: sp238SCoordinator(t, shard).ComputeId,
		Domain: func() []byte { return []byte(sp238Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, destination.SetBindingSource(binding))
	require.NoError(t, destination.SetSetupRoleInventory(receiver.registry.roleInventory))
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: receiver.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: o.m.origin.codec.hasher, Shard: shard, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	// Readiness is the one upstream input still represented by a test source.
	require.NoError(t, seal.SetSetupReadiness(&sp237Readiness{}))
	require.NoError(t, destination.SetSealGate(seal))
	stateHash := func(roles []byte) []byte {
		return o.m.origin.codec.hasher.Compute(string(qualRecordFrame([]byte("DRWA/ADMIN/STATE/candidate1"),
			[]byte(sp238Domain), target, append([]byte(adminRolesKeyPrefix), o.i.token...), roles,
			append([]byte(adminNonceKeyPrefix), o.i.token...), nil)))
	}
	payload := []byte(core.BuiltInFunctionSetESDTRole + "@" + hex.EncodeToString(o.i.token) + "@" + hex.EncodeToString(role))
	action := &x55RoleAction{available: 1000000, request: AdminEffectRequest{
		Operation: "DRWAApplyTokenAdmin", Origin: sp226Hash([]byte("SYNTHETIC-X55-ROLE-ORIGIN")),
		TokenID: o.i.token, TokenType: family, Binding: "CURRENT_CEB", Epoch: 1, Payload: payload,
		Legs: []AdminEffectLeg{{Shard: shard, Target: target,
			Predecessor: stateHash(nil), Result: stateHash(sp232Roles(string(role)))}},
	}}
	native := qualSystemSCNative(t, o.accounts, o.i.w.candidate)
	native.context.SetSCAddress(core.ESDTSCAddress)
	contract, ok := native.contract.(vm.DRWASelectedRoleContract)
	require.True(t, ok)
	caller, err := NewNativeSelectedRoleCaller(o.i.w.candidate.ingress, o.m.origin, owner, contract, action,
		sp238SCoordinator(t, core.MetachainShardId))
	require.NoError(t, err)
	context, err := o.i.w.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	candidate := o.i.w.candidate
	var output *vmcommon.VMOutput
	err = candidate.writer.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		call := LeaseOperationCall{Input: &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
			CallerAddr: o.i.ctx.issuer, CallValue: big.NewInt(0), CallType: vmData.DirectCall, GasProvided: 1000000,
		}, RecipientAddr: bytes.Clone(core.ESDTSCAddress)}, Operation: op, Context: context,
			Accounts: o.accounts, Boundary: candidate.writer.boundary, Headers: o.i.w.hook, candidate: candidate}
		var inner error
		output, inner = caller.Grant(call, o.i.token, target, role)
		return nil, inner
	})
	require.NoError(t, err)
	require.NotNil(t, output)
	require.Equal(t, 1, action.called)
	require.Len(t, sp232Transfers(output), 1)
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(o.accounts, o.m.origin.codec.marshaller)
	require.NoError(t, err)
	record, err := reader.TokenAdminRecord(o.i.token)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAManagerAddress, record.Owner)
	require.Len(t, record.Roles, 1)
	require.Equal(t, target, record.Roles[0].Address)
	require.Equal(t, [][]byte{role}, record.Roles[0].Roles)
	count, _, err := o.effects.Read(o.i.token)
	require.NoError(t, err)
	require.Equal(t, uint64(1), count, "the admin effect remains pending until the shard's native ACK")
	transfer := sp232Transfers(output)[0]
	leg, err := destination.ProcessBuiltinFunction(nil, nil,
		sp232Input(t, registryDeltaSystemAddress(shard), transfer, "SYNTHETIC-X55-ROLE-RESULT"))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, leg.ReturnCode)
	require.Equal(t, sp232Roles(string(role)), receiver.value(target, append([]byte(adminRolesKeyPrefix), o.i.token...)))
	_, holders, err := receiver.registry.roleInventory.read(o.i.token)
	require.NoError(t, err)
	require.Equal(t, [][]byte{target}, holders, "native destination retained the current SETUP role holder")
	// The installed convergence reader now observes the executed shard's
	// applied-leg item and closes the exact retained source effect. The
	// canonical witness comes from the in-process shard result harness.
	receiver.settle()
	o.m.meta.block.hash, o.m.meta.block.header = receiver.f.bHash, receiver.f.w.Consumer
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: o.accounts, Records: o.m.origin.codec,
		Reader: receiver.f.reader, Block: o.m.meta.block, Limits: sp223Ample(), EvidenceBytes: 1 << 20,
		Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilySetup: o.m.gate}})
	require.NoError(t, err)
	owner.args.Evidence = host
	carrier, err := owner.carrier()
	require.NoError(t, err)
	_, arguments, err := parsers.NewCallArgsParser().ParseData(string(transfer.Data))
	require.NoError(t, err)
	envelope, err := carrier.decode(arguments[0])
	require.NoError(t, err)
	appliedKey, err := carrier.appliedKey(envelope.effectID, envelope.legID)
	require.NoError(t, err)
	progress, err := owner.Acknowledge(envelope.effectID, 0, sp223Evidence(t, receiver.witness(appliedKey)), 1000)
	require.NoError(t, err)
	require.True(t, progress.Closed)
	pending, err := owner.Read(envelope.effectID)
	require.NoError(t, err)
	require.Nil(t, pending)
	count, _, err = o.effects.Read(o.i.token)
	require.NoError(t, err)
	require.Zero(t, count)
	admin, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: o.accounts,
		Marshaller: o.m.origin.codec.marshaller, Hasher: o.m.origin.codec.hasher,
		RecordBytes: 4096, Shards: 3, Reader: reader, OpenEffects: o.effects.OpenEffects})
	require.NoError(t, err)
	observedHash, err := admin.verifyMetaSetupAdminState(o.i.token, 1, o.m.ceb.hash)
	require.NoError(t, err)
	require.Equal(t, o.m.ceb.body.expectedTokenAdminStateHash, observedHash,
		"U02's metachain admin readback follows the protected manager mutation")
}
