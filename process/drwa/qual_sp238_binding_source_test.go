package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38, SP2-32's carry "the shard's local binding source": with the
// product's RegistrationBindingSource on each shard's real destination
// function — no test fixture deciding the binding — the registration's real
// readiness legs, opened by the real drivers on the metachain, are admitted
// and applied on every shard, and every shard's applied items exist.
func sp238BindingShards(t *testing.T, w *sp238Drivers) []*AdminEffectFunction {
	t.Helper()
	functions := make([]*AdminEffectFunction, len(w.shards))
	for id, s := range w.shards {
		coordinator := &sp238ShardOf{shards: 3}
		function, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: s.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: s.f.reader.accounts.args.Hasher, Classifier: s.registry, BuiltIns: s.builtIns, Shard: s.id,
			ShardOf: coordinator.ComputeId, Domain: func() []byte { return s.domain }, RecordBytes: 4096})
		require.NoError(t, err)
		source, err := NewRegistrationBindingSource(s.store, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
		require.NoError(t, err)
		require.False(t, source.IsInterfaceNil())
		require.NoError(t, function.SetGenesisBindingSource(source))
		// The fixture source stays the source of every other leg.
		require.NoError(t, function.SetBindingSource(s.binding))
		require.NoError(t, s.builtIns.Replace(AdminEffectFunctionName, function))
		functions[id] = function
	}
	return functions
}

// sp238ShardOf is the address rule of the test network: the last byte.
type sp238ShardOf struct{ shards uint32 }

func (c *sp238ShardOf) ComputeId(address []byte) uint32 {
	if len(address) == 0 {
		return core.MetachainShardId
	}
	if id := uint32(address[len(address)-1]); id < c.shards {
		return id
	}
	return core.MetachainShardId
}

func TestQualSP238ReadinessLegsAreAdmittedByTheShardsOwnBindingSource(t *testing.T) {
	w := sp238DriversNew(t)
	functions := sp238BindingShards(t, w)
	token := []byte(sp232Token)
	w.acknowledgeMember(0, 1, 2)
	output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<20)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 6)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	for i, leg := range legs {
		w.apply(uint32(i%3), leg)
	}
	for shard, function := range functions {
		for _, id := range ids {
			key, value, readErr := function.AppliedLeg(id)
			require.NoError(t, readErr, "shard %d", shard)
			require.NotEmpty(t, key)
			require.NotEmpty(t, value)
		}
		require.Zero(t, w.shards[shard].binding.calls, "the test fixture's binding source was not asked")
	}
}

func TestQualSP238BindingSourceAdmitsOnlyReadinessLegsOfATokenNotYetActivated(t *testing.T) {
	w := sp238DriversNew(t)
	s := w.shards[0]
	source, err := NewRegistrationBindingSource(s.store, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	token, family := []byte(sp232Token), []byte(core.SemiFungibleESDT)
	typeLeg := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: family,
		Function: core.ESDTSetTokenType, Arguments: [][]byte{token, family}, Target: core.SystemAccountAddress}
	burnLeg := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: family,
		Function: vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, Arguments: [][]byte{token}, Target: core.SystemAccountAddress}
	require.NoError(t, source.VerifyAdminEffect(typeLeg))
	require.NoError(t, source.VerifyAdminEffect(burnLeg))

	step := uint64(1)
	other := []byte("OTHER-abcdef")
	for label, change := range map[string]func(e *AdminEffect){
		"the current CEB":                     func(e *AdminEffect) { e.Binding = "CURRENT_CEB" },
		"a terminal binding":                  func(e *AdminEffect) { e.Binding = "TERMINAL" },
		"no binding":                          func(e *AdminEffect) { e.Binding = "" },
		"a prepared CEB of epoch 2":           func(e *AdminEffect) { e.Epoch = 2 },
		"epoch 0":                             func(e *AdminEffect) { e.Epoch = 0 },
		"a governed action":                   func(e *AdminEffect) { e.ActionID = []byte("action") },
		"a plan digest":                       func(e *AdminEffect) { e.PlanDigest = []byte("plan") },
		"a plan step":                         func(e *AdminEffect) { e.PlanStep = &step },
		"another operation":                   func(e *AdminEffect) { e.Operation = "DRWAMetadataMutation" },
		"another target":                      func(e *AdminEffect) { e.Target = make([]byte, 32) },
		"a token this shard has no member of": func(e *AdminEffect) { e.TokenID, e.Arguments[0] = other, other },
		"no valid token":                      func(e *AdminEffect) { e.TokenID = []byte("token") },
		"a role assignment":                   func(e *AdminEffect) { e.Function = core.BuiltInFunctionSetESDTRole },
		"setting the burn-for-all state":      func(e *AdminEffect) { e.Function = vmcommon.BuiltInFunctionESDTSetBurnRoleForAll },
		"the function's token is another":     func(e *AdminEffect) { e.Arguments[0] = other },
		"one argument more":                   func(e *AdminEffect) { e.Arguments = append(e.Arguments, []byte{1}) },
		"no arguments":                        func(e *AdminEffect) { e.Arguments = nil },
	} {
		for _, base := range []AdminEffect{typeLeg, burnLeg} {
			leg := base
			leg.Arguments = append([][]byte(nil), base.Arguments...)
			change(&leg)
			require.ErrorIs(t, source.VerifyAdminEffect(leg), ErrRegistrationBinding, "%s (%s)", label, base.Function)
		}
	}
	// The type leg: another family than the envelope's, and no family.
	wrong := typeLeg
	wrong.Arguments = [][]byte{token, []byte(core.MetaESDT)}
	require.ErrorIs(t, source.VerifyAdminEffect(wrong), ErrRegistrationBinding)
	wrong = typeLeg
	wrong.TokenType, wrong.Arguments = nil, [][]byte{token, nil}
	require.ErrorIs(t, source.VerifyAdminEffect(wrong), ErrRegistrationBinding)
	require.ErrorIs(t, (*RegistrationBindingSource)(nil).VerifyAdminEffect(typeLeg), ErrRegistrationBinding)

	// Once the token is activated on this shard — it holds a lifecycle record
	// or a current CEB pointer of it — this source admits nothing more.
	sp237Put(t, s, sp232Token, 1, "SETUP")
	require.ErrorIs(t, source.VerifyAdminEffect(typeLeg), ErrRegistrationBinding, "a lifecycle record")
	require.ErrorIs(t, source.VerifyAdminEffect(burnLeg), ErrRegistrationBinding, "a lifecycle record")
	pointed := w.shards[1]
	second, err := NewRegistrationBindingSource(pointed.store, &marshal.GogoProtoMarshalizer{}, pointed.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, second.VerifyAdminEffect(typeLeg))
	pointer := qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), qualA38Hash([]byte("genesis CEB")))
	sp238Put(t, pointed.store, append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...), pointer)
	require.ErrorIs(t, second.VerifyAdminEffect(typeLeg), ErrRegistrationBinding, "a current CEB pointer")

	// Construction.
	_, err = NewRegistrationBindingSource(nil, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.ErrorIs(t, err, ErrRegistrationBinding)
}
