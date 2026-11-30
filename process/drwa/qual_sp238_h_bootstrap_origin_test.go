package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test inputs, not proposed values.
var sp238BootstrapPrice = CarrierPrice{Source: 3000, Destination: 700, Success: 60, Refund: 80, Completion: 400}

type sp238Members struct {
	acknowledged bool
	err          error
}

func (m *sp238Members) MemberAcknowledged([]byte) (bool, error) { return m.acknowledged, m.err }

type sp238Readiness struct {
	verify, effectsErr error
	appliedErr         error
	refuse             string
	keyPrefix          string
	ids                [][]byte
}

func (r *sp238Readiness) Verify([]byte) error              { return r.verify }
func (r *sp238Readiness) Effects([]byte) ([][]byte, error) { return r.ids, r.effectsErr }

// AppliedLeg is the TEST form of the metachain's knowledge of a shard's
// applied-leg item: the key the test reader of applied items gives, and a
// refusal of the value named in refuse.
func (r *sp238Readiness) AppliedLeg(_, effectID []byte, _ uint32, value []byte) ([]byte, error) {
	if r.appliedErr != nil || string(value) == r.refuse {
		return nil, ErrBurnForAllNotReady
	}
	return append([]byte(r.keyPrefix+"applied key of "), effectID...), nil
}

// sp238Origin is the metachain of a registered token: the consumed intent
// and association in state, the bootstrap phase created, the member
// acknowledged, the shards' native state ready, the carrier class priced.
type sp238Origin struct {
	t         *testing.T
	b         *sp238Bootstrap // one shard and the fixture's intent
	meta      *sp279World
	members   *sp238Members
	readiness *sp238Readiness
	origin    *BootstrapStateOrigin
	phaseKey  []byte
}

func sp238OriginNew(t *testing.T) *sp238Origin {
	t.Helper()
	o := &sp238Origin{t: t, b: sp238BootstrapNew(t), members: &sp238Members{acknowledged: true},
		readiness: &sp238Readiness{ids: [][]byte{[]byte("type effect"), []byte("unset effect")}}}
	o.meta = sp279World_(t, sp223Ample(), map[string]CarrierPrice{BootstrapStateCarrierClass: sp238BootstrapPrice})
	w, c := o.b.w, o.b.w.x.codec
	token := o.b.call.token
	qualRecordPut(t, o.meta.store, append([]byte(registrationIntentPrefix), w.x.id...), qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	qualRecordPut(t, o.meta.store, append([]byte(registrationAssociationPrefix), token...),
		qualRecordFrame(token, w.x.id, w.x.digest, w.ctx.intentBody, o.b.call.manager))
	// The Activation record the registration writes in the same journal
	// (fixture completion; DEFECTS item 56: the replication requires it).
	qualRecordPut(t, o.meta.store, append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, w.x.id, []byte("BootstrapDeny")))
	f := qualA38Split(o.b.binding)
	o.phaseKey = append([]byte(core.ProtectedKeyPrefix+"DRWA@convergence@"), qualRecordFrame(f[0], f[1], f[3], f[10])...)
	qualRecordPut(t, o.meta.store, o.phaseKey, []byte("the phase record registration created"))
	phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: o.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096, FieldBytes: c.bounds.fieldBytes, RoleBytes: c.bounds.roleBytes,
		MaxMembers: c.bounds.maxMembers, Shards: 3})
	require.NoError(t, err)
	o.origin, err = NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: phase, Funding: o.meta.funding, Members: o.members, Readiness: o.readiness})
	require.NoError(t, err)
	require.False(t, o.origin.IsInterfaceNil())
	require.True(t, (*BootstrapStateOrigin)(nil).IsInterfaceNil())
	return o
}

// data frames the call's data from its definition, independently.
func (o *sp238Origin) data(typeEffect, unsetEffect []byte) string {
	c := o.b.call
	parts := []string{"DRWABootstrapState"}
	for _, a := range [][]byte{c.token, o.b.binding, c.intentID, c.family, c.profile, c.manager, typeEffect, unsetEffect, c.publicSchemaProfile, c.networkProfile,
		c.materials[0], c.materials[1]} {
		parts = append(parts, hex.EncodeToString(a))
	}
	// DEFECTS item 80: the retained Destination entry (sp238BootstrapPrice,
	// 700) is the leg's last argument.
	parts = append(parts, hex.EncodeToString(sp280Limit(sp238BootstrapPrice.Destination)))
	return strings.Join(parts, "@")
}

func (o *sp238Origin) effect() []byte {
	return qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_STATE_EFFECT/experimental1"), o.b.binding))
}

func (o *sp238Origin) refused(label string, run func(*vmcommon.VMOutput) error) {
	o.t.Helper()
	root, journal := qualSP224State(o.t, o.meta.store)
	output := &vmcommon.VMOutput{}
	require.Error(o.t, run(output), label)
	require.Empty(o.t, output.OutputAccounts, label)
	require.NoError(o.t, o.meta.store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(o.t, o.meta.store)
	require.Equal(o.t, root, after, label)
}

// The metachain replicates the bootstrap state of a registered token to every
// shard: one funded call per shard, carrying exactly the phase binding, the
// target's preimage, the two effect identifiers and the authority material;
// and the shard that holds the state accepts that very call.
func TestQualSP238BootstrapStateIsReplicatedFundedToEveryShard(t *testing.T) {
	o := sp238OriginNew(t)
	leg := sp279Leg(sp238BootstrapPrice)
	total := sp279Total(sp238BootstrapPrice, 3)
	output := &vmcommon.VMOutput{}
	remaining, err := o.origin.Replicate(output, o.b.call.token, total+17)
	require.NoError(t, err)
	require.EqualValues(t, 17, remaining)
	require.Len(t, output.OutputAccounts, 3)
	for shard := uint32(0); shard < 3; shard++ {
		account := output.OutputAccounts[string(registryDeltaSystemAddress(shard))]
		require.NotNil(t, account)
		require.Len(t, account.OutputTransfers, 1)
		transfer := account.OutputTransfers[0]
		require.Equal(t, o.data([]byte("type effect"), []byte("unset effect")), string(transfer.Data))
		require.Equal(t, leg, transfer.GasLimit)
		require.Zero(t, transfer.Value.Sign())
		require.Equal(t, vmData.AsynchronousCall, transfer.CallType)
		require.Equal(t, core.ESDTSCAddress, transfer.SenderAddress)
		require.Equal(t, shard, transfer.Index, "after the transfers already in the output")
		require.Equal(t, "@"+hex.EncodeToString(append(o.effect(), uint8(shard)))+"@"+hex.EncodeToString(o.effect()), string(transfer.AsyncData))
	}
	record, err := o.meta.funding.Read(BootstrapStateCarrierClass, o.effect())
	require.NoError(t, err)
	require.NotNil(t, record, "the reservation is retained")

	// The shard that holds the state accepts the emitted call as it is.
	fields := strings.Split(string(output.OutputAccounts[string(registryDeltaSystemAddress(1))].OutputTransfers[0].Data), "@")
	arguments := make([][]byte, len(fields)-1)
	for i, field := range fields[1:] {
		arguments[i], err = hex.DecodeString(field)
		require.NoError(t, err)
	}
	result, err := o.b.owner().Function().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: leg, CallType: vmData.AsynchronousCall,
		Arguments: arguments}, RecipientAddr: registryDeltaSystemAddress(1), Function: fields[0]})
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, result.ReturnCode)
	require.NotEmpty(t, o.b.value(o.b.ackKey()))
	require.NotEmpty(t, o.b.value(o.b.stateKey()))

	// Once: a second replication is refused; one shard is redriven at the
	// retained entries; a shard the effect has no leg for is refused.
	o.refused("a second replication", func(out *vmcommon.VMOutput) error { _, e := o.origin.Replicate(out, o.b.call.token, total); return e })
	again := &vmcommon.VMOutput{}
	_, err = o.origin.Redrive(again, o.b.call.token, 1, total)
	require.NoError(t, err)
	require.Len(t, again.OutputAccounts, 1)
	require.Equal(t, o.data([]byte("type effect"), []byte("unset effect")), string(again.OutputAccounts[string(registryDeltaSystemAddress(1))].OutputTransfers[0].Data))
	o.refused("a redrive of a shard that does not exist", func(out *vmcommon.VMOutput) error { _, e := o.origin.Redrive(out, o.b.call.token, 3, leg); return e })

	// The native callback of shard 1 gives its leg its one outcome.
	callback := func() *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(1), CallValue: big.NewInt(0),
			GasProvided: sp238BootstrapPrice.Completion, CallType: vmData.AsynchronousCallBack,
			Arguments: [][]byte{{0}, []byte("DRWABootstrapState"), o.b.call.token}}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: "callBack"}
	}
	for label, change := range map[string]func(*vmcommon.ContractCallInput){
		"not a callback":              func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCall },
		"another function":            func(i *vmcommon.ContractCallInput) { i.Function = "other" },
		"another recipient":           func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(0) },
		"a value":                     func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"a user as caller":            func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{9}, 32) },
		"a shard that does not exist": func(i *vmcommon.ContractCallInput) { i.CallerAddr = registryDeltaSystemAddress(3) },
		"a failed call":               func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte{4} },
		"the registry delta's form":   func(i *vmcommon.ContractCallInput) { i.Arguments = [][]byte{{0}, o.b.call.token, make([]byte, 8)} },
		"the seal's form": func(i *vmcommon.ContractCallInput) {
			i.Arguments = [][]byte{{0}, o.b.call.token, make([]byte, 8), []byte("OPEN")}
		},
		"another token": func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("OTHER-abcdef") },
		"no token":      func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("token") },
	} {
		input := callback()
		change(input)
		_, _, _, outcomeErr := o.origin.Outcome(input)
		require.Error(t, outcomeErr, label)
	}
	_, _, _, err = o.origin.Outcome(nil)
	require.ErrorIs(t, err, ErrBootstrapState)
	shard, token, outcome, err := o.origin.Outcome(callback())
	require.NoError(t, err)
	require.EqualValues(t, 1, shard)
	require.Equal(t, o.b.call.token, token)
	require.True(t, outcome.Applied)
	require.False(t, outcome.Terminal)
	_, _, outcome, err = o.origin.Outcome(callback())
	require.NoError(t, err)
	require.False(t, outcome.Applied, "a leg has one outcome")
}

// The replication is refused, with nothing emitted and nothing reserved,
// while any precondition does not hold.
func TestQualSP238BootstrapStateReplicationPreconditions(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	fault := errors.New("selected fault")
	for label, change := range map[string]func(*sp238Origin){
		"a shard has not acknowledged the member": func(o *sp238Origin) { o.members.acknowledged = false },
		"the member read fails":                   func(o *sp238Origin) { o.members.err = fault },
		"the shards' native state is not ready":   func(o *sp238Origin) { o.readiness.verify = ErrBurnForAllNotReady },
		"the effects cannot be read":              func(o *sp238Origin) { o.readiness.effectsErr = fault },
		"no effect":                               func(o *sp238Origin) { o.readiness.ids = nil },
		"three effects":                           func(o *sp238Origin) { o.readiness.ids = append(o.readiness.ids, []byte("third")) },
		"the token is not registered": func(o *sp238Origin) {
			qualRecordPut(o.t, o.meta.store, append([]byte(registrationAssociationPrefix), o.b.call.token...), nil)
		},
		"the phase does not exist": func(o *sp238Origin) { qualRecordPut(o.t, o.meta.store, o.phaseKey, nil) },
	} {
		o := sp238OriginNew(t)
		change(o)
		_, err := o.meta.store.Commit()
		require.NoError(t, err)
		o.refused(label, func(out *vmcommon.VMOutput) error { _, e := o.origin.Replicate(out, o.b.call.token, total); return e })
		o.refused(label+" (redrive)", func(out *vmcommon.VMOutput) error { _, e := o.origin.Redrive(out, o.b.call.token, 1, total); return e })
		record, err := o.meta.funding.Read(BootstrapStateCarrierClass, o.effect())
		require.NoError(t, err)
		require.Nil(t, record, label)
	}
	o := sp238OriginNew(t)
	o.refused("one gas unit too few", func(out *vmcommon.VMOutput) error { _, e := o.origin.Replicate(out, o.b.call.token, total-1); return e })
	_, err := o.origin.Replicate(nil, o.b.call.token, total)
	require.ErrorIs(t, err, ErrBootstrapState, "no output")

	// A family without a type leg: one effect, in the second place.
	o.readiness.ids = [][]byte{[]byte("unset effect")}
	output := &vmcommon.VMOutput{}
	_, err = o.origin.Replicate(output, o.b.call.token, total)
	require.NoError(t, err)
	require.Equal(t, o.data(nil, []byte("unset effect")), string(output.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0].Data))

	// Construction.
	phase := o.origin.args.Phase
	for label, args := range map[string]ArgsBootstrapStateOrigin{
		"no phase owner": {Funding: o.meta.funding, Members: o.members, Readiness: o.readiness},
		"no funding":     {Phase: phase, Members: o.members, Readiness: o.readiness},
		"no members":     {Phase: phase, Funding: o.meta.funding, Readiness: o.readiness},
		"no readiness":   {Phase: phase, Funding: o.meta.funding, Members: o.members},
		"funding of another store": {Phase: phase, Funding: sp279World_(t, sp223Ample(), map[string]CarrierPrice{BootstrapStateCarrierClass: sp238BootstrapPrice}).funding,
			Members: o.members, Readiness: o.readiness},
	} {
		built, buildErr := NewBootstrapStateOrigin(args)
		require.ErrorIs(t, buildErr, ErrBootstrapState, label)
		require.Nil(t, built, label)
	}
}

// The production owners satisfy the two preconditions' interfaces.
var (
	_ BootstrapMembers        = (*RegistrationEffectsOwner)(nil)
	_ BootstrapShardReadiness = (*BurnForAllReadiness)(nil)
)

// Edges of the emission: an output that already has transfers, one whose
// transfer index is the last possible, a nil account in the output, and a
// carrier class priced so that a leg gets no gas.
func TestQualSP238BootstrapStateEmissionEdges(t *testing.T) {
	o := sp238OriginNew(t)
	total := sp279Total(sp238BootstrapPrice, 3)
	other := registryDeltaSystemAddress(0)
	output := &vmcommon.VMOutput{OutputAccounts: map[string]*vmcommon.OutputAccount{string(other): {Address: other, BalanceDelta: big.NewInt(0),
		OutputTransfers: []vmcommon.OutputTransfer{{Index: 6, Value: big.NewInt(0)}}}}}
	_, err := o.origin.Replicate(output, o.b.call.token, total)
	require.NoError(t, err)
	require.Len(t, output.OutputAccounts[string(other)].OutputTransfers, 2)
	require.EqualValues(t, 7, output.OutputAccounts[string(other)].OutputTransfers[1].Index)
	require.EqualValues(t, 9, output.OutputAccounts[string(registryDeltaSystemAddress(2))].OutputTransfers[0].Index)

	for label, bad := range map[string]*vmcommon.VMOutput{
		"a nil account in the output": {OutputAccounts: map[string]*vmcommon.OutputAccount{"x": nil}},
		"the last transfer index is taken": {OutputAccounts: map[string]*vmcommon.OutputAccount{"x": {Address: []byte("x"),
			OutputTransfers: []vmcommon.OutputTransfer{{Index: ^uint32(0)}}}}},
	} {
		fresh := sp238OriginNew(t)
		_, err = fresh.origin.Replicate(bad, fresh.b.call.token, total)
		require.ErrorIs(t, err, ErrBootstrapState, label)
		_, err = fresh.origin.Redrive(bad, fresh.b.call.token, 1, total)
		require.Error(t, err, label)
	}

	// A class whose leg has no gas: a call without gas would be applied and
	// never answered, so nothing is emitted.
	free := sp238OriginNew(t)
	free.meta.notifier.schedule = sp279Schedule(map[string]CarrierPrice{BootstrapStateCarrierClass: {Source: 10}})
	free.meta.prices.GasScheduleChange(free.meta.notifier.schedule)
	out := &vmcommon.VMOutput{}
	_, err = free.origin.Replicate(out, free.b.call.token, 1000)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Empty(t, out.OutputAccounts)
}
