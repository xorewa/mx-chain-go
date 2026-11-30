package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/sharding"
)

// The worlds of the setup half of SP2-38 deliverable 4 (Lane S). A node here
// is a real account store with the real block-chain hook as time source, the
// real containment owner, the one CEB decoder and the product's lifecycle
// reader over the node's own host. The CEB is a body of the format with all
// its dependency materials (Lane H's sp238NewCEB).

const sp238SToken = "TOKEN-abcdef"

type sp238SNode struct {
	t        *testing.T
	shard    uint32
	store    *qualNativeStore
	boundary *RollbackContainment
	hook     *hooks.BlockChainHookImpl
	context  *HeaderTimeContext
	coord    sharding.Coordinator
	codec    *registrationRecords
	gate     *LocalDependencyGate
	host     *setupCurrentHost
	reader   *currentLifecycleReader
}

func sp238SCodec(t *testing.T, store *qualNativeStore) *registrationRecords {
	t.Helper()
	codec, err := newRegistrationRecords(store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	return codec
}

// reader builds the node's host and lifecycle reader over what the node has.
func (n *sp238SNode) build() {
	n.t.Helper()
	var err error
	n.codec = sp238SCodec(n.t, n.store)
	n.host, err = newSetupCurrentHost(n.codec, n.hook, n.coord)
	require.NoError(n.t, err)
	require.False(n.t, n.host.IsInterfaceNil())
	current, err := newCurrentLocalDependencies(n.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 64, n.host)
	require.NoError(n.t, err)
	n.reader, err = newCurrentLifecycleReader(current, n.boundary, n.hook, n.coord)
	require.NoError(n.t, err)
}

func (n *sp238SNode) value(key []byte) []byte { return qualRegistryValue(n.t, n.store, string(key)) }

func (n *sp238SNode) put(key, value []byte) { qualRecordPut(n.t, n.store, key, value) }

func (n *sp238SNode) root() []byte {
	root, err := n.store.RootHash()
	require.NoError(n.t, err)
	return root
}

// read runs the reader inside the node's containment owner.
func (n *sp238SNode) read(ceb *sp238CEB, consume func(lifecycleReadView) (*vmcommon.VMOutput, error)) error {
	return n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return n.reader.withCurrent(n.context, ceb.body.token, ceb.body.epoch, ceb.hash, consume)
	})
}

func sp238SLifecycleKey(token string) []byte {
	return append([]byte(lifecycleRecordPrefix), qualRecordFrame([]byte(token))...)
}

func sp238SLifecycle(token string, epoch uint64, phase string) []byte {
	return qualRecordFrame([]byte(token), binary.BigEndian.AppendUint64(nil, epoch), []byte(phase))
}

// sp238SCEB is the genesis CEB of the worlds: fungible, with a supply origin
// of the three-shard coordinator.
func sp238SCEB(t *testing.T, plan string, origin []byte) *sp238CEB {
	t.Helper()
	coord, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	return sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(origin), coord.ComputeId(origin)
	})
}

// sp238SMeta is a metachain node on which the real registration and the real
// activation ran with this CEB as genesis: the registry member, the
// association, the consumed intent, the Active record, the lifecycle record
// SETUP, the body and the pointer are the product's own writes. The
// dependency materials are installed through the gate's replica writer.
func sp238SMeta(t *testing.T, plan string, origin []byte) (*sp238SNode, *sp238CEB, *qualActivationFixture) {
	t.Helper()
	x := qualActivationForPlan(t, plan)
	t.Cleanup(x.f.end)
	ceb := sp238SCEB(t, plan, origin)
	x.genesis, x.h.genesis = bytes.Clone(ceb.raw), bytes.Clone(ceb.raw)
	sp238SActivate(t, x)
	n := &sp238SNode{t: t, shard: core.MetachainShardId, store: x.f.store, boundary: x.f.boundary, hook: x.f.hook}
	var err error
	n.coord, err = sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	n.gate = sp238Gate(t, n.store)
	ceb.install(t, n.gate, -1)
	n.context, err = n.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	n.build()
	return n, ceb, x
}

// sp238SActivationReplica is the ONE place that stands for what reaches an
// execution shard before the setup half begins, until those producers exist:
//   - the shard registry's member item, which the registry delta writes
//     (Lane E; `DRWA@membership@` + token = 01);
//   - what Lane H's activation replication will write (its answer of 29
//     November 2026): the Activation record replica with exactly the
//     metachain's bytes, the lifecycle record SETUP, the CEB body, the current
//     pointer and every dependency material (the last three through the
//     gate's own replica writer).
func sp238SActivationReplica(t *testing.T, store *qualNativeStore, gate *LocalDependencyGate, ceb *sp238CEB, activation []byte) {
	t.Helper()
	token := string(ceb.body.token)
	qualRecordPut(t, store, shardMemberKey(ceb.body.token), []byte{1})
	qualRecordPut(t, store, append([]byte(registrationActivationPrefix), ceb.body.token...), activation)
	qualRecordPut(t, store, sp238SLifecycleKey(token), sp238SLifecycle(token, ceb.body.epoch, "SETUP"))
	ceb.install(t, gate, -1)
}

// sp238SShard is an execution shard node holding the activation replica of
// the metachain node meta.
func sp238SShard(t *testing.T, id uint32, ceb *sp238CEB, activation []byte) *sp238SNode {
	t.Helper()
	n := &sp238SNode{t: t, shard: id, store: qualRegistrationStore(t, 0)}
	n.gate = sp238Gate(t, n.store)
	sp238SActivationReplica(t, n.store, n.gate, ceb, activation)
	_, err := n.store.Commit()
	require.NoError(t, err)
	n.boundary, err = NewRollbackContainment(n.store)
	require.NoError(t, err)
	n.coord, err = sharding.NewMultiShardCoordinator(3, id)
	require.NoError(t, err)
	n.hook, _ = qualT42Hook(t, n.store, id, true)
	n.context, _ = qualT42Install(t, n.hook, id, 1)
	n.build()
	return n
}

func sp238SActivation(n *sp238SNode) []byte {
	return n.value(append([]byte(registrationActivationPrefix), []byte(sp238SToken)...))
}

// sp238SActivate runs the product's activation from a completed bootstrap
// readiness phase, the only entry that writes the Active record with its
// readiness commitment (activateFromReadinessOwned). The phase itself, its
// acknowledgements and its host are synthetic here, as in the activation
// records' own test: the bootstrap chain is Lane H's.
func sp238SActivate(t *testing.T, x *qualActivationFixture) {
	t.Helper()
	s, owner, h := x.f.store, x.f.boundary, blake2b.NewBlake2b()
	ctx, err := x.f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	token, id := []byte(sp238SToken), x.f.owner.id
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	before := qualRecordFrame(token, id, []byte("BootstrapDeny"))
	target := h.Compute(string(qualRecordFrame(before, x.f.body.requestedTokenFamily, x.f.body.creationProfile, x.f.owner.manager, []byte{1})))
	association := qualActivationValue(t, s, append([]byte(registrationAssociationPrefix), token...))
	lineage := qualRecordFrame(x.f.body.networkDomain, token, id, x.f.owner.digest, []byte("CONSUMED"))
	tr := convergenceTransition{action: id, digest: x.f.owner.digest, token: token, version: 1, target: target,
		dependencies: bytes.Repeat([]byte{0x5b}, 32), requiredSet: h.Compute(string(set)), shards: []uint32{0, 1, 2},
		context: &convergencePhaseContext{family: []byte("BOOTSTRAP_READINESS"), phase: []byte("TYPE_PROFILE_READINESS"), lineage: lineage,
			predecessor: h.Compute(string(association))}}
	binding := qualRecordFrame(tr.context.family, id, tr.digest, tr.context.phase, token, qualA38U64(1), tr.target, tr.dependencies,
		tr.requiredSet, set, tr.context.lineage, tr.context.predecessor)
	key := append([]byte(convergencePrefix), qualRecordFrame(tr.context.family, id, tr.context.phase, tr.context.lineage)...)
	phaseHost := &qualConvergenceHost{t: t, store: s, binding: binding, key: key, acks: make(map[string]uint32),
		faults: make(map[string]error), hooks: make(map[string]func())}
	readiness, err := newConvergenceRecords(s, owner, x.f.owner.records.marshaller, h, 4096, 3, phaseHost)
	require.NoError(t, err)
	require.NoError(t, readiness.create(tr))
	for i, shard := range tr.shards {
		local := bytes.Repeat([]byte{byte(i + 7)}, 32)
		phaseHost.acks[string(qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, shard), local))] = shard
		require.NoError(t, readiness.acknowledge(tr, shard, local, []byte("synthetic-S-R-H-M-B-proof")))
	}
	require.NoError(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := x.a.activateFromReadinessOwned(op, ctx, readiness, tr, x.genesis, []byte("synthetic-complete-activation-proof"))
		return []*vmcommon.VMOutput{out}, e
	}))
}

// sp238SBinding is the independently framed binding of one setup phase of the
// world's token under ceb: state is the lifecycle state the phase belongs to,
// before the state before it (empty for readiness).
func sp238SBinding(ceb *sp238CEB, phase, state, before string, dependencies []byte) []byte {
	h := blake2b.NewBlake2b()
	token, epoch := ceb.body.token, binary.BigEndian.AppendUint64(nil, ceb.body.epoch)
	set := qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	predecessor := bytes.Clone(ceb.hash)
	if before != "" {
		predecessor = h.Compute(string(sp238SLifecycle(string(token), ceb.body.epoch, before)))
	}
	return qualRecordFrame([]byte("SETUP_LIFECYCLE"), h.Compute(string(qualRecordFrame([]byte("SETUP_LIFECYCLE"), token, epoch, ceb.hash))),
		ceb.hash, []byte(phase), token, epoch, h.Compute(string(sp238SLifecycle(string(token), ceb.body.epoch, state))), dependencies,
		h.Compute(string(set)), set, qualRecordFrame(token, epoch, ceb.hash), predecessor)
}

func sp238SReady(t *testing.T, ceb *sp238CEB) []byte {
	return sp238SBinding(ceb, "SETUP_READY_ACK", "SETUP", "", ceb.commitment(t))
}

// withSetup gives the shard node its setup owner, as the node factory does.
func (n *sp238SNode) withSetup() *SetupShard {
	n.t.Helper()
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(n.t, n.store)})
	require.NoError(n.t, err)
	require.NoError(n.t, setup.SetHeaderTimeSource(n.hook))
	return setup
}

// sp238SCall is the native call of a setup phase as the metachain's result
// arrives on a shard. Its last argument is the destination work limit of the
// world's retained SetupPhase price (DEFECTS 80; format only).
func sp238SCall(shard uint32, token string, epoch uint64, phase string, binding []byte) *vmcommon.ContractCallInput {
	limit := binary.BigEndian.AppendUint64(nil, sp238SPrices[SetupPhaseCarrierClass].Destination)
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
		CallType: vmData.AsynchronousCall, GasProvided: 777,
		Arguments: [][]byte{[]byte(token), binary.BigEndian.AppendUint64(nil, epoch), []byte(phase), binding, limit}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: SetupPhaseFunctionName}
}

// The independently framed initial records of a fungible token.
func sp238SSupplyRecord(ceb *sp238CEB) []byte {
	return qualRecordFrame([]byte{0, 0, 0, 1}, ceb.body.token, []byte{0, 0, 0, 0}, ceb.body.supplyOrigin,
		binary.BigEndian.AppendUint32(nil, ceb.body.supplyOriginShard), nil, nil, nil, make([]byte, 8))
}

func sp238SPositionRecord(ceb *sp238CEB) []byte {
	return qualRecordFrame([]byte{0, 0, 0, 1}, ceb.body.token, []byte{0, 0, 0, 0}, []byte{1}, common.EmptyTrieHash, nil, make([]byte, 8))
}

func sp238SOuterKey(prefix, token string) []byte {
	return append([]byte(prefix), qualRecordFrame([]byte(token))...)
}

func sp238SHashOrNone(record []byte) []byte {
	if len(record) == 0 {
		return nil
	}
	return blake2b.NewBlake2b().Compute(string(record))
}

func sp238SCoordinator(t *testing.T, shard uint32) sharding.Coordinator {
	t.Helper()
	coord, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	return coord
}
