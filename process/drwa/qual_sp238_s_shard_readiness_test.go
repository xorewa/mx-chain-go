package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
)

func sp238SShards(t *testing.T, plan string) (*sp238SNode, *sp238CEB, []*sp238SNode) {
	t.Helper()
	meta, ceb, _ := sp238SMeta(t, plan, qualContainmentAddress)
	var shards []*sp238SNode
	for id := uint32(0); id < 3; id++ {
		shards = append(shards, sp238SShard(t, id, ceb, sp238SActivation(meta)))
	}
	return meta, ceb, shards
}

// The readiness phase on every execution shard, for both closure plans,
// through the built-in call as the native processor enters it. A shard first
// initializes exactly the protocol-owned records the CEB gives it (the
// SupplyState on the supply-origin shard only, the PositionTrackingState only
// under preserve-and-close), then commits to them and acknowledges, in one
// journal. Every written value is compared with an independently framed
// expectation. The same call again changes nothing.
func TestQualSP238SShardInitializesThenAcknowledgesReadiness(t *testing.T) {
	h := blake2b.NewBlake2b()
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		t.Run(plan, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, plan)
			binding := sp238SReady(t, ceb)
			for _, n := range shards {
				function := n.withSetup().Function()
				require.False(t, function.IsInterfaceNil())
				// Owner entry 331 option C: a shard carrier is off the user-callable
				// built-in surface; only its native delivery reaches it.
				require.False(t, function.IsActive())
				require.True(t, function.(NativeCarrier).IsDRWANativeCarrier())
				function.SetNewGasConfig(nil)
				require.Same(t, SetupShardOf(function).args.Accounts, n.store)

				supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
				require.Empty(t, n.value(supplyKey))
				require.Empty(t, n.value(positionKey))
				output, err := function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
				require.NoError(t, err, "shard %d", n.shard)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
				// DEFECTS 80: the call consumes its retained destination work
				// limit (before: none of its gas, 777 left).
				require.Equal(t, uint64(777)-sp238SPrices[SetupPhaseCarrierClass].Destination, output.GasRemaining, "the call consumes its limit")
				require.Equal(t, [][]byte{[]byte("DRWASetupPhase"), []byte(sp238SToken), {0, 0, 0, 0, 0, 0, 0, 1}, []byte("SETUP_READY_ACK")}, output.ReturnData)
				require.False(t, vmcommon.ValidateToken(output.ReturnData[0]), "the first field is no token identifier")

				var supply, positions []byte
				if n.shard == ceb.body.supplyOriginShard {
					supply = sp238SSupplyRecord(ceb)
				}
				if plan == "preserve-and-close" {
					positions = sp238SPositionRecord(ceb)
				}
				require.Equal(t, supply, n.value(supplyKey), "shard %d supply", n.shard)
				require.Equal(t, positions, n.value(positionKey), "shard %d positions", n.shard)
				require.Equal(t, qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 1}, ceb.hash, sp238SHashOrNone(supply), sp238SHashOrNone(positions)),
					n.value(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)))
				shard := binary.BigEndian.AppendUint32(nil, n.shard)
				require.Equal(t, h.Compute(string(qualRecordFrame(binding, shard, sp238SHashOrNone(supply), sp238SHashOrNone(positions), ceb.commitment(t)))),
					n.value(append([]byte("E"+"LRONDDRWA@setupReadinessState@"), h.Compute(string(binding))...)))
				require.Equal(t, h.Compute(string(qualRecordFrame(binding, shard))),
					n.value(append([]byte(convergenceAckPrefix), h.Compute(string(binding))...)), "the phase's acknowledgement item")
				// The shard's open-effect accumulator of the token exists from
				// now on, as explicit state: count 0, the empty set.
				require.Equal(t, qualRecordFrame([]byte("DRWA/OPEN_EFFECTS/experimental1"), []byte(sp238SToken), make([]byte, 8), make([]byte, 32)),
					n.value(append([]byte("E"+"LRONDDRWA@openEffects@"), qualRecordFrame([]byte(sp238SToken))...)))
				// The lifecycle record is untouched: readiness changes no phase.
				require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP"), n.value(sp238SLifecycleKey(sp238SToken)))

				// Both closure plans: the configured supply-origin shard reads
				// its own canonical readiness, with its original records unchanged.
				if n.shard == ceb.body.supplyOriginShard {
					setup := SetupShardOf(function)
					host := &setupShardHost{setup: setup, token: ceb.body.token, epoch: 1, cebHash: ceb.hash}
					_, _, local, localErr := setup.localState(host)
					require.NoError(t, localErr)
					require.Same(t, setup, local.setup)
					root, journal := n.root(), n.store.JournalLen()
					require.NoError(t, local.verifyNativeSetupSupplyReadiness(ceb.body.token, 1))
					require.Equal(t, root, n.root())
					require.Equal(t, journal, n.store.JournalLen())
				}

				root := n.root()
				_, err = function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
				require.NoError(t, err, "the same call again")
				require.Equal(t, root, n.root(), "and nothing changes")
			}
			// The origin shard is one of the three.
			require.Less(t, ceb.body.supplyOriginShard, uint32(3))
		})
	}
}

func sp238SOuterKeyPlain(prefix, token string) []byte {
	return append([]byte(prefix), qualRecordFrame([]byte(token))...)
}

// refused requires an error from a call on the shard and no write.
func (n *sp238SNode) refused(label string, function vmcommon.BuiltinFunction, input *vmcommon.ContractCallInput) {
	n.t.Helper()
	root, journal := n.root(), n.store.JournalLen()
	output, err := function.ProcessBuiltinFunction(nil, nil, input)
	require.Error(n.t, err, label)
	require.EqualError(n.t, err, "invalid DRWA setup phase on this shard", label)
	require.Nil(n.t, output, label)
	require.Equal(n.t, root, n.root(), label)
	require.Equal(n.t, journal, n.store.JournalLen(), label)
}

// Every refusal of the readiness call: the form of the call, the shard's own
// state, each coordinate of the binding altered alone, a missing dependency,
// state that was not written by this shard's initialization. Each leaves the
// shard's store exactly as it was.
func TestQualSP238SShardReadinessRefusals(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	origin := shards[ceb.body.supplyOriginShard]
	binding := sp238SReady(t, ceb)
	good := func() *vmcommon.ContractCallInput {
		return sp238SCall(origin.shard, sp238SToken, 1, "SETUP_READY_ACK", binding)
	}

	// Without the node's time source nothing is produced.
	bare, err := NewSetupShard(ArgsSetupShard{Accounts: origin.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: origin.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: origin.gate, Effects: sp238SEffects2(t, origin.store)})
	require.NoError(t, err)
	origin.refused("no time source", bare.Function(), good())

	setup := origin.withSetup()
	function := setup.Function()
	require.ErrorIs(t, setup.SetHeaderTimeSource(origin.hook), ErrSetupShard, "a second time source")

	// The form of the call.
	forms := map[string]func(*vmcommon.ContractCallInput){
		"no input":                   nil,
		"another caller":             func(i *vmcommon.ContractCallInput) { i.CallerAddr = bytes.Repeat([]byte{9}, 32) },
		"a direct call":              func(i *vmcommon.ContractCallInput) { i.CallType = vmData.DirectCall },
		"a callback":                 func(i *vmcommon.ContractCallInput) { i.CallType = vmData.AsynchronousCallBack },
		"no value":                   func(i *vmcommon.ContractCallInput) { i.CallValue = nil },
		"a value":                    func(i *vmcommon.ContractCallInput) { i.CallValue = big.NewInt(1) },
		"another shard's address":    func(i *vmcommon.ContractCallInput) { i.RecipientAddr = registryDeltaSystemAddress(origin.shard + 1) },
		"three arguments":            func(i *vmcommon.ContractCallInput) { i.Arguments = i.Arguments[:3] },
		"five arguments":             func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments, []byte("x")) },
		"an epoch of seven bytes":    func(i *vmcommon.ContractCallInput) { i.Arguments[1] = i.Arguments[1][1:] },
		"epoch zero":                 func(i *vmcommon.ContractCallInput) { i.Arguments[1] = make([]byte, 8) },
		"another epoch":              func(i *vmcommon.ContractCallInput) { i.Arguments[1] = []byte{0, 0, 0, 0, 0, 0, 0, 2} },
		"no token identifier":        func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("token") },
		"another token":              func(i *vmcommon.ContractCallInput) { i.Arguments[0] = []byte("OTHER-abcdef") },
		"the seal's phase":           func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("SETUP_SEALED") },
		"an unknown phase":           func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("SETUP") },
		"quiescence before the seal": func(i *vmcommon.ContractCallInput) { i.Arguments[2] = []byte("DRWAQuiescenceAck") },
		"no binding":                 func(i *vmcommon.ContractCallInput) { i.Arguments[3] = nil },
		"bytes that are no binding":  func(i *vmcommon.ContractCallInput) { i.Arguments[3] = []byte{0xff, 0xff} },
	}
	for label, alter := range forms {
		var input *vmcommon.ContractCallInput
		if alter != nil {
			input = good()
			alter(input)
		}
		origin.refused(label, function, input)
	}

	// Each coordinate of the binding altered alone.
	fields := sp226Split(binding)
	require.Len(t, fields, 12)
	other := blake2b.NewBlake2b().Compute("other")
	two := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1})
	for index, replacement := range map[int][]byte{
		0: []byte("RETIREMENT_SEAL"), 1: other, 2: other, 3: []byte("DRWAQuiescenceAck"), 4: []byte("OTHER-abcdef"),
		5: {0, 0, 0, 0, 0, 0, 0, 2}, 6: other, 7: other, 8: other, 9: two, 10: qualRecordFrame([]byte("other")), 11: other,
	} {
		changed := make([][]byte, len(fields))
		copy(changed, fields)
		changed[index] = replacement
		origin.refused("binding field altered", function, sp238SCall(origin.shard, sp238SToken, 1, "SETUP_READY_ACK", qualRecordFrame(changed...)))
	}
	// A shard set that is consistent with its own hash but not the configured one.
	changed := make([][]byte, len(fields))
	copy(changed, fields)
	changed[8], changed[9] = blake2b.NewBlake2b().Compute(string(two)), two
	origin.refused("two of three shards", function, sp238SCall(origin.shard, sp238SToken, 1, "SETUP_READY_ACK", qualRecordFrame(changed...)))
	// A binding without the context coordinates (the currentization form).
	origin.refused("ten fields", function, sp238SCall(origin.shard, sp238SToken, 1, "SETUP_READY_ACK", qualRecordFrame(fields[:10]...)))

	// The shard's own state, each altered alone and restored.
	supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
	activationKey := append([]byte(registrationActivationPrefix), []byte(sp238SToken)...)
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame([]byte(sp238SToken))...)
	dependencyKey := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(ceb.references[0].Kind, ceb.references[0].ID, ceb.references[0].Version)...)
	for _, c := range []struct {
		label      string
		key, value []byte
	}{
		{"not a member", shardMemberKey([]byte(sp238SToken)), nil},
		{"no lifecycle record", sp238SLifecycleKey(sp238SToken), nil},
		{"already sealed", sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED")},
		{"already open", sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN")},
		{"a lifecycle record of another epoch", sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 2, "SETUP")},
		{"a lifecycle record that does not decode", sp238SLifecycleKey(sp238SToken), []byte{0xff}},
		{"no activation record", activationKey, nil},
		{"BootstrapDeny", activationKey, qualRecordFrame([]byte(sp238SToken), other, []byte("BootstrapDeny"))},
		{"no current CEB", pointerKey, nil},
		{"a dependency missing", dependencyKey, nil},
		{"a dependency of other bytes", dependencyKey, []byte("other material")},
		{"a supply record this shard did not initialize", supplyKey, sp238SSupplyRecord(ceb)},
		{"a position record this shard did not initialize", positionKey, sp238SPositionRecord(ceb)},
		{"an initialization item without records", sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken),
			qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 1}, ceb.hash, sp238SHashOrNone(sp238SSupplyRecord(ceb)), sp238SHashOrNone(sp238SPositionRecord(ceb)))},
		{"an accumulator this shard's initialization did not create", append([]byte(openEffectsPrefix), qualRecordFrame([]byte(sp238SToken))...),
			qualRecordFrame([]byte(openEffectsTag), []byte(sp238SToken), make([]byte, 8), make([]byte, 32))},
		{"another acknowledgement under this binding", append([]byte(convergenceAckPrefix), blake2b.NewBlake2b().Compute(string(binding))...), other},
		{"another readiness commitment under this binding", append([]byte(setupReadinessStatePrefix), blake2b.NewBlake2b().Compute(string(binding))...), other},
	} {
		old := origin.value(c.key)
		origin.put(c.key, c.value)
		origin.refused(c.label, function, good())
		origin.put(c.key, old)
	}

	// After every refusal the unaltered shard still produces its readiness.
	_, err = function.ProcessBuiltinFunction(nil, nil, good())
	require.NoError(t, err)

	// A shard whose state moved after its initialization (a setup effect on
	// the supply) no longer commits to "the exact initialized" state under a
	// new binding; the acknowledgement it already gave stands.
	moved := qualRecordFrame([]byte{0, 0, 0, 1}, ceb.body.token, []byte{0, 0, 0, 0}, ceb.body.supplyOrigin,
		binary.BigEndian.AppendUint32(nil, ceb.body.supplyOriginShard), []byte{5}, []byte{5}, nil, make([]byte, 8))
	origin.put(supplyKey, moved)
	root := origin.root()
	_, err = function.ProcessBuiltinFunction(nil, nil, good())
	require.NoError(t, err, "the acknowledged phase instance is a repeat")
	require.Equal(t, root, origin.root())
}

// A refusal after initialization has begun leaves nothing of it: the records,
// the initialization item and the commitment are written in the journal of
// the call and go with it. And the owner rebuilt over the same store (a
// restart) continues from exactly what the store holds, at each boundary.
func TestQualSP238SShardReadinessIsAtomicAndSurvivesRestart(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	binding := sp238SReady(t, ceb)
	input := func() *vmcommon.ContractCallInput {
		return sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", binding)
	}
	supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
	stateKey := append([]byte(setupReadinessStatePrefix), blake2b.NewBlake2b().Compute(string(binding))...)

	// The last write of the call is refused (a conflicting commitment is in
	// the way): initialization had run, and nothing of it remains.
	n.put(stateKey, []byte("in the way"))
	n.refused("refused at the commitment", n.withSetup().Function(), input())
	require.Empty(t, n.value(supplyKey))
	require.Empty(t, n.value(positionKey))
	require.Empty(t, n.value(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)))
	n.put(stateKey, nil)

	// Boundary 1: restart before the call. A new owner over the committed store.
	_, err := n.store.Commit()
	require.NoError(t, err)
	_, err = n.withSetup().Function().ProcessBuiltinFunction(nil, nil, input())
	require.NoError(t, err)
	acknowledged := n.root()

	// Boundary 2: restart after the call was committed. The rebuilt owner
	// reads the acknowledgement it finds and writes nothing.
	_, err = n.store.Commit()
	require.NoError(t, err)
	_, err = n.withSetup().Function().ProcessBuiltinFunction(nil, nil, input())
	require.NoError(t, err)
	require.Equal(t, acknowledged, n.root())

	// Boundary 3: the block that held the call is not committed (the store
	// returns to the root before it): the shard is as it was and the call
	// runs again in full.
	other := shards[(ceb.body.supplyOriginShard+1)%3]
	before := other.root()
	snapshot := other.store.JournalLen()
	_, err = other.withSetup().Function().ProcessBuiltinFunction(nil, nil, sp238SCall(other.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
	require.NoError(t, err)
	require.NotEqual(t, before, other.root())
	require.NoError(t, other.store.RevertToSnapshot(snapshot))
	require.Equal(t, before, other.root())
	_, err = other.withSetup().Function().ProcessBuiltinFunction(nil, nil, sp238SCall(other.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
	require.NoError(t, err)
	require.Equal(t, sp238SPositionRecord(ceb), other.value(positionKey))
	require.Empty(t, other.value(supplyKey), "a shard that is not the supply origin holds no SupplyState")
}

// The owner is built only from complete native dependencies of one shard.
func TestQualSP238SShardOwnerConstruction(t *testing.T) {
	meta, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	args := func() ArgsSetupShard {
		return ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)}
	}
	for label, alter := range map[string]func(*ArgsSetupShard){
		"no accounts":                            func(a *ArgsSetupShard) { a.Accounts = nil },
		"no coordinator":                         func(a *ArgsSetupShard) { a.Coordinator = nil },
		"the metachain":                          func(a *ArgsSetupShard) { a.Coordinator = meta.coord },
		"no gate":                                func(a *ArgsSetupShard) { a.Dependencies = nil },
		"no accumulator owner":                   func(a *ArgsSetupShard) { a.Effects = nil },
		"the accumulator owner of another store": func(a *ArgsSetupShard) { a.Effects = sp238SEffects2(t, shards[1].store) },
		"the gate of another store":              func(a *ArgsSetupShard) { a.Dependencies = shards[1].gate },
		"no marshaller":                          func(a *ArgsSetupShard) { a.Marshaller = nil },
		"no record bound":                        func(a *ArgsSetupShard) { a.RecordBytes = 0 },
		"no amount bound":                        func(a *ArgsSetupShard) { a.AmountBytes = 0 },
		"an amount bound over the record's":      func(a *ArgsSetupShard) { a.AmountBytes = 5000 },
	} {
		a := args()
		alter(&a)
		_, err := NewSetupShard(a)
		require.Error(t, err, label)
	}
	setup, err := NewSetupShard(args())
	require.NoError(t, err)
	require.False(t, setup.IsInterfaceNil())
	var none *SetupShard
	require.True(t, none.IsInterfaceNil())
	require.ErrorIs(t, setup.SetHeaderTimeSource(nil), ErrSetupShard)
	require.ErrorIs(t, setup.SetHeaderTimeSource(shards[1].hook), ErrSetupShard, "the time source of another store")
	require.ErrorIs(t, setup.SetQuiescenceSource(nil), ErrSetupShard)
	require.Nil(t, SetupShardOf(nil))
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Shard: 0, Shards: 3, RecordBytes: 4096, Dependencies: n.gate})
	require.NoError(t, err)
	require.Nil(t, SetupShardOf(seal.Function()), "another owner's call")

	// The hosts of a call, at their own bounds.
	host := &setupShardHost{setup: setup, token: []byte(sp238SToken), epoch: 1, cebHash: ceb.hash}
	require.False(t, host.IsInterfaceNil())
	root, err := host.EmptyRoot(uint32(core.Fungible), true)
	require.NoError(t, err)
	require.Equal(t, common.EmptyTrieHash, root)
	root, err = host.EmptyRoot(uint32(core.SemiFungible), false)
	require.NoError(t, err)
	require.Equal(t, common.EmptyTrieHash, root)
	_, err = host.EmptyRoot(uint32(core.Fungible), false)
	require.Error(t, err, "a fungible token has no nonce root")
	_, err = host.EmptyRoot(uint32(core.NonFungible), true)
	require.Error(t, err, "a family that is not admitted")
	supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
	token, value := []byte(sp238SToken), []byte("record")
	require.NoError(t, host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, positionKey}, [][]byte{value, value}))
	for label, err := range map[string]error{
		"another token":           host.ReserveInitialization([]byte("OTHER-abcdef"), 1, ceb.hash, [][]byte{supplyKey}, [][]byte{value}),
		"another epoch":           host.ReserveInitialization(token, 2, ceb.hash, [][]byte{supplyKey}, [][]byte{value}),
		"another CEB":             host.ReserveInitialization(token, 1, value, [][]byte{supplyKey}, [][]byte{value}),
		"no record":               host.ReserveInitialization(token, 1, ceb.hash, nil, nil),
		"three records":           host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, positionKey, supplyKey}, [][]byte{value, value, value}),
		"unequal lists":           host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey}, nil),
		"another key":             host.ReserveInitialization(token, 1, ceb.hash, [][]byte{[]byte("other")}, [][]byte{value}),
		"the same key twice":      host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, supplyKey}, [][]byte{value, value}),
		"an empty record":         host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey}, [][]byte{nil}),
		"a record over the bound": host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey}, [][]byte{make([]byte, 5000)}),
	} {
		require.Error(t, err, label)
	}
	view := lifecycleReadView{token: token, cebEpoch: 1, cebHash: ceb.hash, closurePlan: []byte("burn-and-retire"),
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: uint32(core.NonFungible)}
	require.Error(t, host.VerifyLocalSetupState(nil, view, nil, nil), "a family that is not admitted")
	view.cebEpoch = 2
	require.Error(t, host.VerifyLocalSetupState(nil, view, nil, nil), "another epoch than the call's")
	require.True(t, errors.Is(setup.Produce(token, 1, "SETUP_READY_ACK", nil), ErrSetupShard))
}

// The same readiness for every token family that carries nonces, under both
// closure plans: the supply-origin shard's SupplyState starts with the empty
// nonce root (a fungible token's has none), every shard's
// PositionTrackingState (preserve-and-close only) carries the family, and the
// shard commits to exactly those records. Each record is compared with an
// independently framed expectation.
func TestQualSP238SShardReadinessOfTheNonceFamilies(t *testing.T) {
	h := blake2b.NewBlake2b()
	families := map[string]core.ESDTType{"NonFungibleESDTv2": core.NonFungibleV2, "DynamicNFT": core.DynamicNFT, "SemiFungible": core.SemiFungible,
		"MetaFungible": core.MetaFungible, "DynamicSFT": core.DynamicSFT, "DynamicMeta": core.DynamicMeta}
	coord := sp238SCoordinator(t, core.MetachainShardId)
	for name, family := range families {
		for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
			require.True(t, nonceFamily(family), name)
			ceb := sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
				b.tokenType = uint32(family)
				b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
			})
			binding := sp238SReady(t, ceb)
			familyBytes := binary.BigEndian.AppendUint32(nil, uint32(family))
			origins := 0
			for id := uint32(0); id < 3; id++ {
				label := fmt.Sprintf("%s, %s, shard %d", name, plan, id)
				n := sp238SShard(t, id, ceb, qualRecordFrame([]byte(sp238SToken), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
				output, err := n.withSetup().Function().ProcessBuiltinFunction(nil, nil, sp238SCall(id, sp238SToken, 1, "SETUP_READY_ACK", binding))
				require.NoError(t, err, label)
				require.Equal(t, vmcommon.Ok, output.ReturnCode, label)
				var supply, positions []byte
				if id == ceb.body.supplyOriginShard {
					origins++
					supply = qualRecordFrame([]byte{0, 0, 0, 1}, ceb.body.token, familyBytes, ceb.body.supplyOrigin,
						binary.BigEndian.AppendUint32(nil, id), nil, nil, common.EmptyTrieHash, make([]byte, 8))
				}
				if plan == "preserve-and-close" {
					positions = qualRecordFrame([]byte{0, 0, 0, 1}, ceb.body.token, familyBytes, []byte{1}, common.EmptyTrieHash, nil, make([]byte, 8))
				}
				require.Equal(t, supply, n.value(sp238SOuterKey(supplyStatePrefix, sp238SToken)), label+": supply")
				require.Equal(t, positions, n.value(sp238SOuterKey(positionTrackingPrefix, sp238SToken)), label+": positions")
				require.Equal(t, h.Compute(string(qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, id), sp238SHashOrNone(supply),
					sp238SHashOrNone(positions), ceb.commitment(t)))),
					n.value(append([]byte(setupReadinessStatePrefix), h.Compute(string(binding))...)), label+": the commitment")
				require.NotEmpty(t, n.value(append([]byte(convergenceAckPrefix), h.Compute(string(binding))...)), label+": acknowledged")
			}
			require.Equal(t, 1, origins)
		}
	}

	// A family the initialization does not know is refused and writes nothing.
	ceb := sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", func(b *cebBody) {
		b.tokenType = 99
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), coord.ComputeId(qualContainmentAddress)
	})
	n := sp238SShard(t, ceb.body.supplyOriginShard, ceb, qualRecordFrame([]byte(sp238SToken), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
	n.refused("a family that is none of the token families", n.withSetup().Function(),
		sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
}

// The shard's host of one readiness call, called directly as the setup
// initialization and the local-state reader call it: what it reserves and
// what it accepts as the shard's initialized state; and the owner's
// write-once item.
func TestQualSP238SShardHostChecks(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	setup := n.withSetup()
	token := []byte(sp238SToken)
	host := &setupShardHost{setup: setup, token: token, epoch: 1, cebHash: ceb.hash}
	supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
	supply, positions := sp238SSupplyRecord(ceb), sp238SPositionRecord(ceb)

	// Reservation: exactly this token, epoch and CEB; one or two records,
	// each one of the two protocol records of the token, each once, bounded.
	require.NoError(t, host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, positionKey}, [][]byte{supply, positions}))
	require.NoError(t, host.ReserveInitialization(token, 1, ceb.hash, [][]byte{positionKey}, [][]byte{positions}))
	for label, e := range map[string]error{
		"another token":                 host.ReserveInitialization([]byte("OTHER-abcdef"), 1, ceb.hash, [][]byte{supplyKey}, [][]byte{supply}),
		"another epoch":                 host.ReserveInitialization(token, 2, ceb.hash, [][]byte{supplyKey}, [][]byte{supply}),
		"another CEB hash":              host.ReserveInitialization(token, 1, sp226Hash([]byte("other")), [][]byte{supplyKey}, [][]byte{supply}),
		"no record":                     host.ReserveInitialization(token, 1, ceb.hash, nil, nil),
		"three records":                 host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, positionKey, supplyKey}, [][]byte{supply, positions, supply}),
		"a key without value":           host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, positionKey}, [][]byte{supply}),
		"an empty value":                host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey}, [][]byte{nil}),
		"a value over the record bound": host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey}, [][]byte{make([]byte, 4097)}),
		"a key that is neither record":  host.ReserveInitialization(token, 1, ceb.hash, [][]byte{sp238SLifecycleKey(sp238SToken)}, [][]byte{supply}),
		"another token's record":        host.ReserveInitialization(token, 1, ceb.hash, [][]byte{sp238SOuterKey(supplyStatePrefix, "OTHER-abcdef")}, [][]byte{supply}),
		"the same record twice":         host.ReserveInitialization(token, 1, ceb.hash, [][]byte{supplyKey, supplyKey}, [][]byte{supply, supply}),
	} {
		require.ErrorIs(t, e, errSetupInitialization, label)
	}

	// The local state: before the shard initialized, nothing is accepted.
	view := lifecycleReadView{token: token, cebHash: ceb.hash, cebEpoch: 1, activation: "Active", lifecycle: "SETUP", closurePlan: ceb.body.closurePlan,
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType}
	require.ErrorIs(t, host.VerifyLocalSetupState(nil, view, supply, positions), errSetupLocalState, "no initialization item yet")
	_, err := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.NoError(t, host.VerifyLocalSetupState(nil, view, supply, positions), "the state the shard's own initialization wrote")
	other := view
	other.token = []byte("OTHER-abcdef")
	later := view
	later.cebEpoch = 2
	rehashed := view
	rehashed.cebHash = sp226Hash([]byte("other"))
	family := view
	family.tokenType = 99
	for label, e := range map[string]error{
		"a view of another token":    host.VerifyLocalSetupState(nil, other, supply, positions),
		"a view of another epoch":    host.VerifyLocalSetupState(nil, later, supply, positions),
		"a view of another CEB":      host.VerifyLocalSetupState(nil, rehashed, supply, positions),
		"a family that is none":      host.VerifyLocalSetupState(nil, family, supply, positions),
		"no supply record":           host.VerifyLocalSetupState(nil, view, nil, positions),
		"no position record":         host.VerifyLocalSetupState(nil, view, supply, nil),
		"a supply record that moved": host.VerifyLocalSetupState(nil, view, append(bytes.Clone(supply), 0), positions),
		"the records exchanged":      host.VerifyLocalSetupState(nil, view, positions, supply),
	} {
		require.Error(t, e, label)
	}
	// The initialization item altered or gone: the same records are refused.
	itemKey := sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)
	item := n.value(itemKey)
	require.NotEmpty(t, item)
	for label, value := range map[string][]byte{"altered": append(bytes.Clone(item), 0), "gone": nil} {
		n.put(itemKey, value)
		require.ErrorIs(t, host.VerifyLocalSetupState(nil, view, supply, positions), errSetupLocalState, "the initialization item "+label)
	}
	n.put(itemKey, item)
	require.NoError(t, host.VerifyLocalSetupState(nil, view, supply, positions))

	// The owner's item is written once: the same value again changes
	// nothing, another value under the same key is refused.
	key := []byte(core.ProtectedKeyPrefix + "DRWA@setupReadinessState@" + "a test item")
	require.NoError(t, setup.put(key, []byte("first")))
	root := n.root()
	require.NoError(t, setup.put(key, []byte("first")))
	require.Equal(t, root, n.root())
	require.ErrorIs(t, setup.put(key, []byte("second")), ErrSetupShard)
	require.Equal(t, []byte("first"), n.value(key))
	// The records the shard holds, as the owner reads them.
	heldSupply, heldPositions, err := setup.heldRecords(token)
	require.NoError(t, err)
	require.Equal(t, supply, heldSupply)
	require.Equal(t, positions, heldPositions)
	none, nothing, err := setup.heldRecords([]byte("OTHER-abcdef"))
	require.NoError(t, err)
	require.Empty(t, none)
	require.Empty(t, nothing)
}

// Inputs outside what the forms can carry are errors, not shortened or
// defaulted forms: a token longer than the record bound at the shard's
// record keys and at the host's reservation; a view without a supply origin
// or with a token that is no identifier at the initial records; a hasher of
// another width at the accumulator; a record bound too small for a lifecycle
// record at the transition's reservation; and a store that cannot be read at
// the origin's read of the CEB body.
func TestQualSP238SInputsTheFormsCannotCarryAreErrors(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	setup := n.withSetup()
	long := append([]byte("LONG-abcdef"), make([]byte, 5000)...)
	_, _, err := setup.heldRecords(long)
	require.Error(t, err)
	host := &setupShardHost{setup: setup, token: long, epoch: 1, cebHash: ceb.hash}
	require.Error(t, host.ReserveInitialization(long, 1, ceb.hash, [][]byte{[]byte("key")}, [][]byte{[]byte("value")}))

	view := lifecycleReadView{token: []byte(sp238SToken), cebHash: ceb.hash, cebEpoch: 1, closurePlan: ceb.body.closurePlan,
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType}
	supply, positions, err := setupInitialRecords(setup.records, view, view.supplyOriginShard)
	require.NoError(t, err)
	require.Equal(t, sp238SSupplyRecord(ceb), supply)
	require.Equal(t, sp238SPositionRecord(ceb), positions)
	for label, alter := range map[string]func(*lifecycleReadView){
		"no supply origin":              func(v *lifecycleReadView) { v.supplyOrigin = nil },
		"a token that is no identifier": func(v *lifecycleReadView) { v.token = []byte("token") },
		"a token over the record bound": func(v *lifecycleReadView) { v.token = long },
	} {
		altered := view
		alter(&altered)
		supply, positions, err = setupInitialRecords(setup.records, altered, altered.supplyOriginShard)
		require.Error(t, err, label)
		require.Nil(t, supply, label)
		require.Nil(t, positions, label)
	}
	// On a shard that is not the origin only the position record is formed:
	// its own refusal.
	elsewhere := view
	elsewhere.token = []byte("token")
	_, _, err = setupInitialRecords(setup.records, elsewhere, (view.supplyOriginShard+1)%3)
	require.Error(t, err, "the position record of a token that is no identifier")

	narrow, err := blake2b.NewBlake2bWithSize(16)
	require.NoError(t, err)
	_, err = NewOpenEffects(ArgsOpenEffects{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: narrow, RecordBytes: 4096})
	require.ErrorIs(t, err, ErrOpenEffects, "a hasher of another width than the empty root's")

	small, err := newRegistrationRecords(n.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 16)
	require.NoError(t, err)
	transition := &setupTransitionHost{approvals: &registrationApprovalCodec{codec: small}}
	require.Error(t, transition.ReserveSetupTransition([]byte(sp238SToken), 1, sp226Hash([]byte("hash")), []byte("before"), []byte("after")),
		"a bound too small for a lifecycle record")
	require.ErrorIs(t, transition.ReserveSetupTransition([]byte(sp238SToken), 1, []byte("short"), nil, nil), ErrSetupTransition, "a hash of another width")

	// The origin's read of the CEB body over a store whose n-th account load
	// or data read fails: the failure is returned, no view.
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	failure := errors.New("store read refused")
	for _, fault := range []*sp238FaultStore{{failure: failure, failLoad: 1}, {failure: failure, failRead: 1}} {
		fault.AccountsAdapter = w.meta.store
		w.origin.codec.state.accounts = fault
		got, viewErr := w.origin.view(w.token(), 1, w.ceb.hash)
		require.ErrorIs(t, viewErr, failure)
		require.Empty(t, got.token)
	}
	w.origin.codec.state.accounts = w.meta.store
	_, err = w.origin.view(w.token(), 1, w.ceb.hash)
	require.NoError(t, err)
	_, err = w.origin.view(long, 1, w.ceb.hash)
	require.Error(t, err, "a token over the record bound")
}

// A readiness call on a shard whose time source has no header in evaluation
// (no block is being executed) is refused and writes nothing; the same call
// inside an evaluation is admitted.
func TestQualSP238SShardReadinessOutsideABlocksEvaluationIsRefused(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	idle, _ := qualT42Hook(t, n.store, n.shard, true)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(idle))
	call := sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb))
	n.refused("no header in evaluation", setup.Function(), call)
	qualT42Install(t, idle, n.shard, 1)
	output, err := setup.Function().ProcessBuiltinFunction(nil, nil, call)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
}

// The shard's own setup-readiness state, as a gate of setup effects reads it
// (Part A 4.1: "A shard accepts a setup effect only after its own local
// setup-readiness state is canonical"): absent before the shard's readiness
// call, present after it for exactly this token and CEB epoch, on this shard
// only; a damaged item is no readiness. The check writes nothing.
func TestQualSP238SShardSetupReadinessAsAGateReadsIt(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	token := []byte(sp238SToken)
	n, other := shards[0], shards[1]
	setup, elsewhere := n.withSetup(), other.withSetup()
	require.ErrorIs(t, setup.VerifySetupReadiness(token, 1), ErrSetupShard, "before the shard's readiness")
	host := &setupShardHost{setup: setup, token: token, epoch: 1, cebHash: ceb.hash}
	boundary, _, local, err := setup.localState(host)
	require.NoError(t, err)
	require.True(t, boundary.nativeOwned)
	require.Same(t, setup, local.setup)
	unbound, err := newSetupLocalStateReader(local.current, host, setup.args.AmountBytes)
	require.NoError(t, err)
	require.ErrorIs(t, unbound.verifyNativeSetupSupplyReadiness(token, 1), errSetupLocalState)
	rootBefore, journalBefore := n.root(), n.store.JournalLen()
	require.ErrorIs(t, local.verifyNativeSetupSupplyReadiness(token, 1), ErrSetupShard)
	require.Equal(t, rootBefore, n.root())
	require.Equal(t, journalBefore, n.store.JournalLen())
	_, err = setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	root, journal := n.root(), n.store.JournalLen()
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	require.NoError(t, local.verifyNativeSetupSupplyReadiness(token, 1))
	require.Equal(t, journal, n.store.JournalLen())
	require.Equal(t, root, n.root(), "the check writes nothing")
	require.ErrorIs(t, elsewhere.VerifySetupReadiness(token, 1), ErrSetupShard, "another shard's readiness is not this shard's")
	var none *SetupShard
	long := append([]byte("LONG-abcdef"), make([]byte, 5000)...)
	for label, e := range map[string]error{
		"another epoch":                 setup.VerifySetupReadiness(token, 2),
		"no epoch":                      setup.VerifySetupReadiness(token, 0),
		"another token":                 setup.VerifySetupReadiness([]byte("OTHER-abcdef"), 1),
		"a token that is no identifier": setup.VerifySetupReadiness([]byte("token"), 1),
		"a token over the record bound": setup.VerifySetupReadiness(long, 1),
		"no owner":                      none.VerifySetupReadiness(token, 1),
	} {
		require.Error(t, e, label)
	}
	key := sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)
	item := n.value(key)
	for label, value := range map[string][]byte{
		"bytes that are no item":    []byte("not an item"),
		"an item of three fields":   qualRecordFrame(make([]byte, 8), ceb.hash, nil),
		"an epoch of another width": qualRecordFrame([]byte{1}, ceb.hash, nil, nil),
		"a hash of another width":   qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("short"), nil, nil),
		"the item gone":             nil,
	} {
		n.put(key, value)
		require.Error(t, setup.VerifySetupReadiness(token, 1), label)
	}
	n.put(key, item)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	// A store that cannot be read is an error, not "not ready" taken as ready.
	failure := errors.New("store read refused")
	setup.codec.state.accounts = &sp238FaultStore{AccountsAdapter: n.store, failure: failure, failRead: 1}
	require.ErrorIs(t, setup.VerifySetupReadiness(token, 1), failure)
}

// DEFECTS item 28 on the shard: a setup phase call executed in a shard block
// for which the shard's time source issues no context because of the block
// itself — here an epoch below the one this hook admits (its cause in this
// world is the header's time form, "milliseconds are unavailable"; this
// package's shard hook has no per-header DRWA enforcement predicate, so the
// before-enforcement answer itself is not produced here). The readiness call
// is refused with an ordinary error — not the fatal class — that carries the
// source's own reason, and writes nothing; in a block the source admits the
// same call is admitted. Called at the shard owner's function, not through
// the hook's built-in admission.
func TestQualSP238SShardReadinessInABlockWithoutATimeContextIsAnOrdinaryRefusal(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	hook, _ := qualT42Hook(t, n.store, n.shard, true)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	call := sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb))

	early := qualT42Header(n.shard, 1)
	switch header := early.(type) {
	case *block.HeaderV3:
		header.Epoch = 9
	default:
		t.Fatalf("the fixture's shard header is %T", early)
	}
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(early)
	require.NoError(t, err)
	require.NoError(t, install(early))
	_, contextErr := hook.EvaluatedHeaderTimeContext()
	require.Error(t, contextErr, "the source issues no context for this block")
	t.Logf("SP2-38_S_EARLY_BLOCK the shard's time source: %v", contextErr)
	root, journal := n.root(), n.store.JournalLen()
	output, err := setup.Function().ProcessBuiltinFunction(nil, nil, call)
	require.Error(t, err)
	require.Nil(t, output)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, "an ordinary refusal of the call")
	require.ErrorIs(t, err, ErrSetupShard)
	require.ErrorIs(t, err, contextErr, "and it carries the source's own reason")
	t.Logf("SP2-38_S_EARLY_BLOCK the readiness call: %v", err)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
	end()

	// The same call in an enforced block of the same shard.
	qualT42Install(t, hook, n.shard, 1)
	output, err = setup.Function().ProcessBuiltinFunction(nil, nil, call)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
}

// A shard's setup owner over every record bound from one byte to 1200 bytes
// above the length of the readiness binding, on a shard that holds what the
// call needs (the shard's dependency gate has its own bound). For each bound
// the owner is either refused at construction, or the readiness call is
// refused and the shard's root is the one before the call, or the call
// succeeds and wrote the acknowledgement. No bound gives a partial write.
// The sweep exists to find a bound under which an earlier check of the call
// passes and a later frame of the same call does not: the readiness state
// item frames the binding with the shard and three hashes, about 110 bytes
// more than the binding. The smallest bound under which the call succeeds is
// far above that, so under every bound that could refuse that frame the call
// has been refused before it (by the reads of the token's larger records).
func TestQualSP238SShardReadinessOverEveryRecordBoundWritesAllOrNothing(t *testing.T) {
	meta, ceb, shards := sp238SShards(t, "preserve-and-close")
	activation := sp238SActivation(meta)
	binding := sp238SReady(t, ceb)
	ackKey, _, err := convergenceAckItem(shards[0].withSetup().codec, binding, shards[0].shard)
	require.NoError(t, err)
	refusedAtConstruction, refused, succeeded, smallest := 0, 0, 0, 0
	for bound := 1; bound <= len(binding)+1200; bound++ {
		// Each bound still has an independent native store and owner. Only
		// the supply-origin shard participates in the call, so construct it
		// directly from the unchanged canonical seed instead of rebuilding
		// the metachain and the two unused sibling shards on every iteration.
		t.Run(fmt.Sprintf("bound %d", bound), func(t *testing.T) {
			n := sp238SShard(t, ceb.body.supplyOriginShard, ceb, bytes.Clone(activation))
			setup, buildErr := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
				Coordinator: n.coord, RecordBytes: bound, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
			if buildErr != nil {
				refusedAtConstruction++
				return
			}
			require.NoError(t, setup.SetHeaderTimeSource(n.hook), "bound %d", bound)
			before := n.root()
			output, callErr := setup.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", binding))
			if callErr != nil {
				refused++
				require.Nil(t, output, "bound %d", bound)
				require.Equal(t, before, n.root(), "bound %d: a refused call leaves the shard as it was", bound)
				require.Empty(t, n.value(ackKey), "bound %d", bound)
				return
			}
			if succeeded == 0 {
				smallest = bound
			}
			succeeded++
			require.Equal(t, vmcommon.Ok, output.ReturnCode, "bound %d", bound)
			require.NotEmpty(t, n.value(ackKey), "bound %d", bound)
		})
	}
	t.Logf("binding %d bytes; bounds 1..%d: %d refused at construction, %d calls refused, %d succeeded, the smallest succeeding bound %d",
		len(binding), len(binding)+1200, refusedAtConstruction, refused, succeeded, smallest)
	require.Positive(t, refused)
	require.Positive(t, succeeded)
	require.Greater(t, smallest, len(binding)+160, "no bound admits the call's reads and refuses the state item's frame")
	require.Equal(t, len(binding)+1200-smallest+1, succeeded, "every bound from the smallest succeeding one on succeeds")
}
