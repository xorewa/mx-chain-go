package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238Applied is a TEST reader of applied-leg items: the production reader
// is the admin-effect destination's and is not built into this owner yet.
type sp238Applied struct {
	items map[string][]byte
	err   error
}

func (a *sp238Applied) IsInterfaceNil() bool { return a == nil }
func (a *sp238Applied) AppliedLeg(effectID []byte) ([]byte, []byte, error) {
	value, applied := a.items[string(effectID)]
	if a.err != nil || !applied {
		return nil, nil, errors.Join(ErrInvalidAdminEffect, a.err)
	}
	return append([]byte("applied key of "), effectID...), value, nil
}

// sp238Bootstrap is one execution shard (shard 1 of 3) that holds a
// registered token as the legs of its registration leave it: member of the
// shard registry, the native type item of its family with the burn-for-all
// flag clear, both admin effects applied. The phase and the call come from
// the metachain's definition for the fixture's intent.
type sp238Bootstrap struct {
	t        *testing.T
	w        *sp238Verifier
	store    *qualNativeStore
	gate     *LocalDependencyGate
	applied  *sp238Applied
	required bool
	binding  []byte
	call     bootstrapStateCall
	typeKey  []byte
}

// sp238IntentChange, when set, alters the fields of the fixture's intent
// body before the worlds of these tests are built from it: the intent's
// digest and identifier are those of the altered body.
var sp238IntentChange func(fields [][]byte)

func sp238BootstrapNew(t *testing.T) *sp238Bootstrap {
	t.Helper()
	w := sp238VerifierNew(t)
	if sp238IntentChange != nil {
		fields := qualA38Split(w.ctx.intentBody)
		sp238IntentChange(fields)
		w.ctx.intentBody = qualRecordFrame(fields...)
		w.x.digest = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), w.ctx.intentBody))
		w.x.id = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), w.ctx.network, w.ctx.issuer, w.ctx.programme, fields[3], w.x.digest))
	}
	c := w.x.codec
	b := &sp238Bootstrap{t: t, w: w, store: qualRegistrationStore(t, 0), required: true,
		applied: &sp238Applied{items: map[string][]byte{"type effect": []byte("type leg applied"), "unset effect": []byte("unset leg applied")}}}
	b.gate = sp238Gate(t, b.store)
	token, manager := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{0x22}, 32)
	intent, err := c.codec.decodeIntentRecord(w.x.id, qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	require.NoError(t, err)
	tr, err := bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 3)
	require.NoError(t, err)
	b.binding = qualRecordFrame(tr.context.family, tr.action, tr.digest, tr.context.phase, token, qualA38U64(1), tr.target, tr.dependencies,
		tr.requiredSet, qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}), tr.context.lineage, tr.context.predecessor)
	family := []byte(sp238Family(t, w))
	b.call = bootstrapStateCall{token: token, binding: b.binding, intentID: w.x.id, family: family, profile: sp238Profile(t, w), manager: manager,
		effects:             [2][]byte{[]byte("type effect"), []byte("unset effect")},
		publicSchemaProfile: qualA38Split(w.ctx.intentBody)[9], networkProfile: qualA38Split(w.ctx.intentBody)[14],
		materials: [][]byte{qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), w.ctx.admission.body),
			qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), w.ctx.pa.body)}}
	b.typeKey = append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	qualRecordPut(t, b.store, shardMemberKey(token), []byte{1})
	qualRecordPut(t, b.store, b.typeKey, []byte{0, burnReadinessTypeByte[string(family)]})
	return b
}

func (b *sp238Bootstrap) args() ArgsBootstrapState {
	c := b.w.x.codec
	return ArgsBootstrapState{Accounts: b.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), Shard: 1, Shards: 3,
		RecordBytes: 4096, FieldBytes: c.bounds.fieldBytes, RoleBytes: c.bounds.roleBytes, MaxMembers: c.bounds.maxMembers,
		Dependencies: b.gate, Applied: b.applied, TypeRequired: func() bool { return b.required }}
}

func (b *sp238Bootstrap) owner() *BootstrapState {
	b.t.Helper()
	s, err := NewBootstrapState(b.args())
	require.NoError(b.t, err)
	return s
}

func (b *sp238Bootstrap) value(key []byte) []byte {
	b.t.Helper()
	account, err := b.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(b.t, err)
	value, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(key)
	require.NoError(b.t, err)
	return value
}

func (b *sp238Bootstrap) ackKey() []byte {
	return append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), qualA38Hash(b.binding)...)
}

func (b *sp238Bootstrap) stateKey() []byte {
	return append([]byte(core.ProtectedKeyPrefix+"DRWA@bootstrapStateAck@"), qualA38Hash(b.binding)...)
}

// expected frames the second item's value from its definition, independently
// of the product: every local hash from the shard's own items.
func (b *sp238Bootstrap) expected(item []byte, burn byte) []byte {
	h := qualA38Hash
	typeState := h(qualRecordFrame(b.typeKey, item))
	admin := h(qualRecordFrame([]byte("applied key of type effect"), []byte("type leg applied"),
		[]byte("applied key of unset effect"), []byte("unset leg applied")))
	membership := h(qualRecordFrame(shardMemberKey(b.call.token), []byte{1}))
	return h(qualRecordFrame([]byte("DRWA/BOOTSTRAP_STATE_ACK/experimental1"), b.binding, []byte{0, 0, 0, 1}, typeState, []byte{burn}, admin,
		membership, sp238BootstrapDependencies(b.t, b.w)))
}

func (b *sp238Bootstrap) refused(label string, s *BootstrapState, call bootstrapStateCall) {
	b.t.Helper()
	root, journal := qualSP224State(b.t, b.store)
	applied, err := s.Apply(call)
	require.Error(b.t, err, label)
	require.False(b.t, applied, label)
	require.NoError(b.t, b.store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(b.t, b.store)
	require.Equal(b.t, root, after, label)
	require.Empty(b.t, b.value(b.ackKey()), label)
	require.Empty(b.t, b.value(b.stateKey()), label)
}

// The shard acknowledges the exact bootstrap state: it stores the authority
// material, writes its own commitment to its local state, then the phase's
// acknowledgement item. The same call again writes nothing.
func TestQualSP238BootstrapStateIsAcknowledgedByTheShardThatHoldsIt(t *testing.T) {
	b := sp238BootstrapNew(t)
	s := b.owner()
	require.False(t, s.IsInterfaceNil())
	require.True(t, (*BootstrapState)(nil).IsInterfaceNil())
	applied, err := s.Apply(b.call)
	require.NoError(t, err)
	require.True(t, applied)
	item := []byte{0, burnReadinessTypeByte[string(b.call.family)]}
	require.Equal(t, b.expected(item, 0), b.value(b.stateKey()), "the shard's commitment to its nine-part state")
	require.Equal(t, qualA38Hash(qualRecordFrame(b.binding, []byte{0, 0, 0, 1})), b.value(b.ackKey()), "the phase's acknowledgement item")
	for i, set := range []*registrationApprovalAuthority{&b.w.ctx.admission, &b.w.ctx.pa} {
		key := append([]byte(core.ProtectedKeyPrefix+"DRWA@dependency@"), qualRecordFrame(append([]byte("authority:"), set.role...), set.setID, set.version)...)
		require.Equal(t, b.call.materials[i], b.value(key), "authority material %d", i)
		require.Equal(t, set.bodyHash, qualA38Hash(b.call.materials[i]))
	}
	root, err := b.store.Commit()
	require.NoError(t, err)
	applied, err = s.Apply(b.call)
	require.NoError(t, err)
	require.False(t, applied)
	again, err := b.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, again, "the same call again writes nothing")

	// A state that changed after the acknowledgement is never acknowledged
	// again with another value.
	qualRecordPut(t, b.store, b.typeKey, []byte{1, item[1]})
	_, err = s.Apply(b.call)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Equal(t, b.expected(item, 0), b.value(b.stateKey()))

	// A native type item is not required while the native type function is
	// not active: the shard then commits to the absent item.
	other := sp238BootstrapNew(t)
	other.required = false
	qualRecordPut(t, other.store, other.typeKey, nil)
	applied, err = other.owner().Apply(other.call)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, other.expected(nil, 0), other.value(other.stateKey()))
}

// Each part of the state altered alone is refused, and nothing is written:
// neither item, no authority material.
func TestQualSP238BootstrapStateRefusedWhenAnyPartDiffers(t *testing.T) {
	h := qualA38Hash
	rebind := func(b *sp238Bootstrap, index int, value []byte) {
		f := qualA38Split(b.binding)
		f[index] = value
		b.binding = qualRecordFrame(f...)
		b.call.binding = b.binding
	}
	for label, change := range map[string]func(*sp238Bootstrap){
		// The call against the binding.
		"another token in the call": func(b *sp238Bootstrap) { b.call.token = []byte("OTHER-abcdef") },
		"another intent":            func(b *sp238Bootstrap) { b.call.intentID = h([]byte("other")) },
		"another family":            func(b *sp238Bootstrap) { b.call.family = []byte(core.SemiFungibleESDT) },
		"another creation profile":  func(b *sp238Bootstrap) { b.call.profile = []byte("other profile") },
		"another manager":           func(b *sp238Bootstrap) { b.call.manager = bytes.Repeat([]byte{0x23}, 32) },
		"no authority material":     func(b *sp238Bootstrap) { b.call.materials = nil },
		"one authority set fewer":   func(b *sp238Bootstrap) { b.call.materials = b.call.materials[:1] },
		"one authority set twice":   func(b *sp238Bootstrap) { b.call.materials = append(b.call.materials, b.call.materials[0]) },
		"another set in place of one": func(b *sp238Bootstrap) {
			b.call.materials[1] = qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), b.w.ctx.independent.body)
		},
		"a material without its tag": func(b *sp238Bootstrap) { b.call.materials[0] = b.w.ctx.admission.body },
		"a material of another tag": func(b *sp238Bootstrap) {
			b.call.materials[0] = qualRecordFrame([]byte("OTHER"), b.w.ctx.admission.body)
		},
		"a material that is no set": func(b *sp238Bootstrap) {
			b.call.materials[0] = qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), []byte("no body"))
		},
		// The binding.
		"another family of phase": func(b *sp238Bootstrap) { rebind(b, 0, []byte(ConvergenceFamilySetup)) },
		"another phase":           func(b *sp238Bootstrap) { rebind(b, 3, []byte("SETUP_READY_ACK")) },
		"version 2":               func(b *sp238Bootstrap) { rebind(b, 5, qualA38U64(2)) },
		"another target":          func(b *sp238Bootstrap) { rebind(b, 6, h([]byte("x"))) },
		"another dependency hash": func(b *sp238Bootstrap) { rebind(b, 7, h([]byte("x"))) },
		"a phase of two shards": func(b *sp238Bootstrap) {
			set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1})
			rebind(b, 9, set)
			rebind(b, 8, h(set))
		},
		"a binding that is none": func(b *sp238Bootstrap) { b.binding = []byte("binding"); b.call.binding = b.binding },
		// The shard's own state.
		"the token is no member here":        func(b *sp238Bootstrap) { qualRecordPut(b.t, b.store, shardMemberKey(b.call.token), nil) },
		"the type item of another family":    func(b *sp238Bootstrap) { qualRecordPut(b.t, b.store, b.typeKey, []byte{0, 5}) },
		"no type item where one is required": func(b *sp238Bootstrap) { qualRecordPut(b.t, b.store, b.typeKey, nil) },
		"a type item of three bytes":         func(b *sp238Bootstrap) { qualRecordPut(b.t, b.store, b.typeKey, []byte{0, 1, 0}) },
		"burn-for-all is set": func(b *sp238Bootstrap) {
			qualRecordPut(b.t, b.store, b.typeKey, []byte{4, burnReadinessTypeByte[string(b.call.family)]})
		},
		"the type leg was not applied here":  func(b *sp238Bootstrap) { delete(b.applied.items, "type effect") },
		"the unset leg was not applied here": func(b *sp238Bootstrap) { delete(b.applied.items, "unset effect") },
		"the applied-leg read fails":         func(b *sp238Bootstrap) { b.applied.err = ErrInvalidAdminEffect },
		// AR-26: a clear flag without the applied normalisation leg is not
		// the normalised state.
		"no burn-normalisation effect named": func(b *sp238Bootstrap) { b.call.effects[1] = nil },
	} {
		b := sp238BootstrapNew(t)
		_, err := b.store.Commit()
		require.NoError(t, err)
		change(b)
		_, err = b.store.Commit()
		require.NoError(t, err)
		b.refused(label, b.owner(), b.call)
		for _, set := range []*registrationApprovalAuthority{&b.w.ctx.admission, &b.w.ctx.pa} {
			key := append([]byte(core.ProtectedKeyPrefix+"DRWA@dependency@"), qualRecordFrame(append([]byte("authority:"), set.role...), set.setID, set.version)...)
			require.Empty(t, b.value(key), label)
		}
	}
}

// A shard that stopped between its two writes (its own commitment written,
// the phase's item not) writes the missing item on the same call and nothing
// else; a shard that holds a commitment to another state refuses.
func TestQualSP238BootstrapStateBetweenTheTwoWrites(t *testing.T) {
	b := sp238BootstrapNew(t)
	s := b.owner()
	item := []byte{0, burnReadinessTypeByte[string(b.call.family)]}
	qualRecordPut(t, b.store, b.stateKey(), b.expected(item, 0))
	require.Empty(t, b.value(b.ackKey()))
	applied, err := s.Apply(b.call)
	require.NoError(t, err)
	require.False(t, applied, "nothing of the state was written again")
	require.Equal(t, qualA38Hash(qualRecordFrame(b.binding, []byte{0, 0, 0, 1})), b.value(b.ackKey()))

	other := sp238BootstrapNew(t)
	qualRecordPut(t, other.store, other.stateKey(), qualA38Hash([]byte("a commitment to another state")))
	_, err = other.owner().Apply(other.call)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Empty(t, other.value(other.ackKey()))
}

// The protected call: only the metachain ESDT contract, by an asynchronous
// call, to this shard's system address; and construction.
func TestQualSP238BootstrapStateCallAndConstruction(t *testing.T) {
	b := sp238BootstrapNew(t)
	function := b.owner().Function()
	// Owner entry 331 option C: a shard carrier is off the user-callable
	// built-in surface; only its native delivery reaches it.
	require.False(t, function.IsActive())
	require.True(t, function.(NativeCarrier).IsDRWANativeCarrier())
	require.False(t, function.IsInterfaceNil())
	function.SetNewGasConfig(nil)
	good := func() *vmcommon.ContractCallInput {
		arguments := [][]byte{b.call.token, b.call.binding, b.call.intentID, b.call.family, b.call.profile, b.call.manager, b.call.effects[0], b.call.effects[1],
			b.call.publicSchemaProfile, b.call.networkProfile}
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: 700, CallType: vmData.AsynchronousCall,
			// DEFECTS item 80: the retained Destination entry (700) last.
			Arguments: append(append(arguments, b.call.materials...), sp280Limit(700))},
			RecipientAddr: registryDeltaSystemAddress(1), Function: BootstrapStateFunctionName}
	}
	for label, change := range map[string]func(*vmcommon.ContractCallInput){
		"a user as caller":        func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{9}, 32) },
		"a direct call":           func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"a value":                 func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"no value":                func(i *vmcommon.ContractCallInput) { i.CallValue = nil },
		"another shard's address": func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(2) },
		"ten arguments":           func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments[:10:10], sp280Limit(700)) },
		"a refused state":         func(i *vmcommon.ContractCallInput) { i.Arguments[5] = bytes.Repeat([]byte{0x23}, 32) },
	} {
		input := good()
		change(input)
		// A refusal writes nothing: the same root and no journal entry.
		root, rootErr := b.store.RootHash()
		require.NoError(t, rootErr)
		journal := b.store.JournalLen()
		output, err := function.ProcessBuiltinFunction(nil, nil, input)
		require.ErrorIs(t, err, ErrBootstrapState, label)
		require.EqualError(t, err, "invalid DRWA bootstrap state", label)
		require.Nil(t, output, label)
		require.Equal(t, journal, b.store.JournalLen(), label)
		after, rootErr := b.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
	}
	output, err := function.ProcessBuiltinFunction(nil, nil, nil)
	require.ErrorIs(t, err, ErrBootstrapState)
	require.Nil(t, output)
	output, err = function.ProcessBuiltinFunction(nil, nil, good())
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	// DEFECTS item 80 (before: 700, all the gas given): the call keeps exactly
	// its Destination entry, 700 of the 700 given.
	require.EqualValues(t, 0, output.GasRemaining)
	require.Equal(t, [][]byte{[]byte("DRWABootstrapState"), b.call.token}, output.ReturnData)
	require.NotEmpty(t, b.value(b.ackKey()))

	for label, change := range map[string]func(*ArgsBootstrapState){
		"no store":                func(a *ArgsBootstrapState) { a.Accounts = nil },
		"no shard count":          func(a *ArgsBootstrapState) { a.Shards = 0 },
		"a shard outside":         func(a *ArgsBootstrapState) { a.Shard = 3 },
		"no gate":                 func(a *ArgsBootstrapState) { a.Dependencies = nil },
		"a gate of another store": func(a *ArgsBootstrapState) { a.Dependencies = sp238Gate(t, qualRegistrationStore(t, 0)) },
		"no applied-leg reader":   func(a *ArgsBootstrapState) { a.Applied = nil },
		"no type rule":            func(a *ArgsBootstrapState) { a.TypeRequired = nil },
		"no field bound":          func(a *ArgsBootstrapState) { a.FieldBytes = 0 },
		"no role bound":           func(a *ArgsBootstrapState) { a.RoleBytes = 0 },
		"no member bound":         func(a *ArgsBootstrapState) { a.MaxMembers = 0 },
		"no record bound":         func(a *ArgsBootstrapState) { a.RecordBytes = 0 },
		"bounds over a record":    func(a *ArgsBootstrapState) { a.FieldBytes = 8192 },
	} {
		args := b.args()
		change(&args)
		s, buildErr := NewBootstrapState(args)
		require.ErrorIs(t, buildErr, ErrBootstrapState, label)
		require.Nil(t, s, label)
	}
	// The commitment's own bounds.
	codec := sp238CEBCodec(t)
	hash := qualA38Hash([]byte("x"))
	local := bootstrapLocalState{typeState: hash, adminState: hash, membership: hash}
	_, err = bootstrapStateCommitment(codec, b.binding, 1, local, hash)
	require.NoError(t, err)
	for label, refused := range map[string]func() error{
		"no codec":                func() error { _, e := bootstrapStateCommitment(nil, b.binding, 1, local, hash); return e },
		"no binding":              func() error { _, e := bootstrapStateCommitment(codec, nil, 1, local, hash); return e },
		"a short dependency hash": func() error { _, e := bootstrapStateCommitment(codec, b.binding, 1, local, hash[:31]); return e },
		"a short local hash": func() error {
			short := local
			short.membership = hash[:31]
			_, e := bootstrapStateCommitment(codec, b.binding, 1, short, hash)
			return e
		},
		"a binding over the record bound": func() error { _, e := bootstrapStateCommitment(codec, make([]byte, 5000), 1, local, hash); return e },
	} {
		require.ErrorIs(t, refused(), ErrBootstrapState, label)
	}
}

// Each data read and each account load of the shard's acknowledgement fails
// in turn: refused, and after the native revert nothing is written. A failed
// save is refused as well.
func TestQualSP238BootstrapStateRefusesOnEveryStoreFault(t *testing.T) {
	probe := sp238BootstrapNew(t)
	fault := &sp238FaultStore{AccountsAdapter: probe.store.AccountsAdapter, failure: errors.New("selected store fault")}
	probe.store.AccountsAdapter = fault
	_, err := probe.owner().Apply(probe.call)
	require.NoError(t, err)
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 5)
	require.Greater(t, loads, 3)
	for n := 1; n <= reads+loads; n++ {
		b := sp238BootstrapNew(t)
		f := &sp238FaultStore{AccountsAdapter: b.store.AccountsAdapter, failure: fault.failure}
		b.store.AccountsAdapter = f
		if n <= reads {
			f.failRead = n
		} else {
			f.failLoad = n - reads
		}
		s := b.owner()
		root, journal := qualSP224State(t, b.store)
		applied, applyErr := s.Apply(b.call)
		require.Error(t, applyErr, "fault %d of %d", n, reads+loads)
		require.False(t, applied)
		f.failRead, f.failLoad = 0, 0
		require.NoError(t, b.store.RevertToSnapshot(journal))
		after, _ := qualSP224State(t, b.store)
		require.Equal(t, root, after, "fault %d", n)
		require.Empty(t, b.value(b.ackKey()), "fault %d", n)
		require.Empty(t, b.value(b.stateKey()), "fault %d", n)
		applied, applyErr = s.Apply(b.call)
		require.NoError(t, applyErr, "after fault %d", n)
		require.True(t, applied)
	}
	b := sp238BootstrapNew(t)
	b.store.saveErr = fault.failure
	_, err = b.owner().Apply(b.call)
	require.ErrorIs(t, err, fault.failure)
}

// A family that needs no type leg has only the burn-normalisation effect: the
// first slot is empty, and the shard commits to that.
func TestQualSP238BootstrapStateWithOnlyTheBurnNormalisationEffect(t *testing.T) {
	b := sp238BootstrapNew(t)
	b.call.effects[0] = nil
	applied, err := b.owner().Apply(b.call)
	require.NoError(t, err)
	require.True(t, applied)
	h := qualA38Hash
	item := []byte{0, burnReadinessTypeByte[string(b.call.family)]}
	admin := h(qualRecordFrame(nil, []byte("applied key of unset effect"), []byte("unset leg applied")))
	require.Equal(t, h(qualRecordFrame([]byte("DRWA/BOOTSTRAP_STATE_ACK/experimental1"), b.binding, []byte{0, 0, 0, 1}, h(qualRecordFrame(b.typeKey, item)),
		[]byte{0}, admin, h(qualRecordFrame(shardMemberKey(b.call.token), []byte{1})), sp238BootstrapDependencies(t, b.w))), b.value(b.stateKey()))
	// The production reader satisfies the owner's interface.
	var _ BootstrapAppliedLegs = (*AdminEffectFunction)(nil)
}

type sp238VectorApplied struct{ items map[string][2][]byte }

func (a *sp238VectorApplied) IsInterfaceNil() bool { return a == nil }
func (a *sp238VectorApplied) AppliedLeg(effectID []byte) ([]byte, []byte, error) {
	item, applied := a.items[string(effectID)]
	if !applied {
		return nil, nil, ErrInvalidAdminEffect
	}
	return item[0], item[1], nil
}

// Known answers of the bootstrap phase binding and of the shard's two
// acknowledgement items, computed outside the product (a Python script kept
// with the row's evidence). For each vector the product decodes the binding
// to the vector's fields, reads from a shard store holding the vector's items
// exactly the vector's three local hashes, computes the vector's second item
// and names both items by the vector's keys and values.
func TestQualSP238BootstrapAcknowledgementVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_bootstrap_ack_vectors.json")
	require.NoError(t, err)
	var file struct {
		Vectors []struct {
			Name         string
			Shards       uint32
			Shard        uint32
			Family       string
			Binding      string     `json:"binding_hex"`
			Target       string     `json:"target_hex"`
			Dependencies string     `json:"dependencies_hex"`
			Authorities  string     `json:"authority_commitment_hex"`
			References   [][]string `json:"authority_references_hex"`
			Creation     string     `json:"creation_profile_hex"`
			Schema       string     `json:"public_schema_profile_hex"`
			Network      string     `json:"network_profile_hex"`
			Lineage      string     `json:"lineage_hex"`
			Predecessor  string     `json:"predecessor_hex"`
			RequiredSet  string     `json:"required_set_hex"`
			TypeKey      string     `json:"type_key_hex"`
			TypeItem     string     `json:"type_item_hex"`
			MemberKey    string     `json:"member_key_hex"`
			Applied      []string   `json:"applied_hex"`
			TypeState    string     `json:"type_state_hex"`
			AdminState   string     `json:"admin_state_hex"`
			Membership   string     `json:"membership_hex"`
			SecondKey    string     `json:"second_item_key_hex"`
			SecondValue  string     `json:"second_item_value_hex"`
			AckKey       string     `json:"ack_item_key_hex"`
			AckValue     string     `json:"ack_item_value_hex"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Len(t, file.Vectors, 2)
	x := func(s string) []byte { return sp238Hex(t, s) }
	for _, v := range file.Vectors {
		codec := sp238CEBCodec(t)
		binding := x(v.Binding)
		b, err := decodeConvergenceBinding(codec, binding)
		require.NoError(t, err, v.Name)
		require.Equal(t, "BOOTSTRAP_READINESS", string(b.Family))
		require.Equal(t, "TYPE_PROFILE_READINESS", string(b.Phase))
		require.EqualValues(t, 1, b.Version)
		require.Equal(t, x(v.Target), b.Target)
		require.Equal(t, x(v.Dependencies), b.Dependencies)
		// Revision 2 (owner decision 76): the product computes the vector's
		// authority commitment from the vector's references, and from it and
		// the vector's three profile values the vector's dependency commitment.
		var references []LocalDependencyReference
		for _, r := range v.References {
			require.Len(t, r, 4)
			references = append(references, LocalDependencyReference{Kind: x(r[0]), ID: x(r[1]), Version: x(r[2]), Hash: x(r[3])})
		}
		authorities, err := LocalDependencyCommitment(codec.hasher, references)
		require.NoError(t, err)
		require.Equal(t, x(v.Authorities), authorities, v.Name)
		dependencies, err := bootstrapDependencyCommitment(codec, authorities, x(v.Creation), x(v.Schema), x(v.Network))
		require.NoError(t, err)
		require.Equal(t, x(v.Dependencies), dependencies, v.Name)
		require.Equal(t, x(v.Lineage), b.Lineage)
		require.Equal(t, x(v.Predecessor), b.Predecessor)
		require.Equal(t, x(v.RequiredSet), b.RequiredSet)
		require.True(t, completeShardSet(b.Shards, v.Shards))

		// A shard store holding the vector's items.
		store := qualRegistrationStore(t, 0)
		require.Equal(t, x(v.MemberKey), shardMemberKey(b.Token))
		require.Equal(t, x(v.TypeKey), append([]byte(adminTokenKeyPrefix), b.Token...))
		qualRecordPut(t, store, x(v.MemberKey), []byte{1})
		if item := x(v.TypeItem); len(item) != 0 {
			qualRecordPut(t, store, x(v.TypeKey), item)
		}
		applied := &sp238VectorApplied{items: map[string][2][]byte{}}
		var effects [2][]byte
		slot := 0
		for i := 0; i < len(v.Applied); slot++ {
			if len(v.Applied[i]) == 0 {
				i++
				continue
			}
			effects[slot] = []byte{byte('a' + slot)}
			applied.items[string(effects[slot])] = [2][]byte{x(v.Applied[i]), x(v.Applied[i+1])}
			i += 2
		}
		owner, err := NewBootstrapState(ArgsBootstrapState{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Shard: v.Shard, Shards: v.Shards, RecordBytes: 4096, FieldBytes: 512, RoleBytes: 64, MaxMembers: 5, Dependencies: sp238Gate(t, store),
			Applied: applied, TypeRequired: func() bool { return len(v.TypeItem) != 0 }})
		require.NoError(t, err)
		local, err := owner.local(bootstrapStateCall{token: b.Token, family: []byte(v.Family), effects: effects})
		require.NoError(t, err, v.Name)
		require.Equal(t, x(v.TypeState), local.typeState, v.Name)
		require.Equal(t, x(v.AdminState), local.adminState, v.Name)
		require.Equal(t, x(v.Membership), local.membership, v.Name)
		require.False(t, local.burnForAll)

		second, err := bootstrapStateCommitment(codec, binding, v.Shard, local, b.Dependencies)
		require.NoError(t, err)
		require.Equal(t, v.SecondValue, hex.EncodeToString(second), v.Name+": the shard's second item")
		require.Equal(t, v.SecondKey, hex.EncodeToString(bootstrapStateAckKey(codec, binding)))
		key, value, err := convergenceAckItem(codec, binding, v.Shard)
		require.NoError(t, err)
		require.Equal(t, v.AckKey, hex.EncodeToString(key))
		require.Equal(t, v.AckValue, hex.EncodeToString(value))
	}
}
