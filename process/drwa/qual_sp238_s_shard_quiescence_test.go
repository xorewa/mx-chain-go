package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// sp238SEffects is a TEST accumulator source. No product code provides one:
// what the open-effect accumulator of a shard is, and who maintains it, is an
// open owner point (decision point Q of the setup half).
type sp238SEffects struct {
	count uint64
	root  []byte
	err   error
	asked [][]byte
}

func (e *sp238SEffects) IsInterfaceNil() bool { return e == nil }
func (e *sp238SEffects) OpenEffects(token []byte) (uint64, []byte, error) {
	e.asked = append(e.asked, bytes.Clone(token))
	return e.count, bytes.Clone(e.root), e.err
}

// sealed applies the metachain's setup seal on the shard through the real seal
// owner, as its replicated call does, and returns the quiescence binding.
func sp238SSeal(t *testing.T, n *sp238SNode, ceb *sp238CEB) []byte {
	t.Helper()
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Shard: n.shard, Shards: 3, RecordBytes: 4096, Dependencies: n.gate})
	require.NoError(t, err)
	// The setup seal is applied only over local state the shard's setup
	// owner attests: the seal has the node's owner as its source.
	require.NoError(t, seal.SetSetupReadiness(n.withSetup()))
	applied, err := seal.Apply(ceb.body.token, 1, "SETUP_SEALED", sp238SBinding(ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", ceb.commitment(t)))
	require.NoError(t, err)
	require.True(t, applied)
	return sp238SBinding(ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", ceb.commitment(t))
}

// The quiescence phase on a shard. On every node of the product it is
// refused: no accumulator source is installed. With a test source that reports
// an empty accumulator, a sealed shard commits to {token, CEB epoch, 0, empty
// root} under the binding and acknowledges; a count, a root that is not the
// empty one, a source failure, a shard that is not sealed and a shard whose
// seal was not acknowledged are refused and write nothing.
func TestQualSP238SShardQuiescence(t *testing.T) {
	h := blake2b.NewBlake2b()
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[2]
	ready := sp238SReady(t, ceb)

	// As the product builds the owner: no source.
	production := n.withSetup()
	_, err := production.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", ready))
	require.NoError(t, err)
	quiescent := sp238SSeal(t, n, ceb)
	call := func() *vmcommon.ContractCallInput {
		return sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent)
	}
	n.refused("no accumulator source on a product node", production.Function(), call())

	source := &sp238SEffects{root: bytes.Clone(common.EmptyTrieHash)}
	setup := n.withSetup()
	require.NoError(t, setup.SetQuiescenceSource(source))
	require.ErrorIs(t, setup.SetQuiescenceSource(source), ErrSetupShard, "a second source")
	function := setup.Function()

	source.count = 1
	n.refused("one open effect", function, call())
	source.count, source.root = 0, h.Compute("a set that is not empty")
	n.refused("a root that is not the empty one", function, call())
	source.root = nil
	n.refused("no root", function, call())
	source.root, source.err = bytes.Clone(common.EmptyTrieHash), errors.New("accumulator unavailable")
	n.refused("the source fails", function, call())
	source.err = nil

	// The fence: the seal of this epoch acknowledged by this shard.
	sealKey := append([]byte(lifecycleSealAckPrefix), qualRecordFrame([]byte(sp238SToken), []byte("SETUP_SEALED"))...)
	marker := n.value(sealKey)
	require.NotEmpty(t, marker)
	n.put(sealKey, nil)
	n.refused("sealed record without the shard's seal acknowledgement", function, call())
	n.put(sealKey, qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 2}, h.Compute("b")))
	n.refused("the seal acknowledgement of another epoch", function, call())
	n.put(sealKey, marker)
	// A readiness binding offered as quiescence, and readiness after the seal.
	n.refused("the readiness binding", function, sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", ready))
	n.refused("a new readiness after the seal", function, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK",
		sp238SBinding(ceb, "SETUP_READY_ACK", "SETUP", "", h.Compute("another dependency hash"))))

	asked := len(source.asked)
	output, err := function.ProcessBuiltinFunction(nil, nil, call())
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("DRWASetupPhase"), []byte(sp238SToken), {0, 0, 0, 0, 0, 0, 0, 1}, []byte("DRWAQuiescenceAck")}, output.ReturnData)
	require.Equal(t, [][]byte{[]byte(sp238SToken)}, source.asked[asked:])
	shard := binary.BigEndian.AppendUint32(nil, n.shard)
	require.Equal(t, h.Compute(string(qualRecordFrame(quiescent, shard, []byte(sp238SToken), []byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8), common.EmptyTrieHash))),
		n.value(append([]byte("E"+"LRONDDRWA@setupQuiescenceState@"), h.Compute(string(quiescent))...)))
	require.Equal(t, h.Compute(string(qualRecordFrame(quiescent, shard))), n.value(append([]byte(convergenceAckPrefix), h.Compute(string(quiescent))...)))
	require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"), n.value(sp238SLifecycleKey(sp238SToken)), "quiescence changes no phase")

	// A repeat changes nothing and asks the source nothing, whatever it holds now.
	source.count = 9
	root, asked := n.root(), len(source.asked)
	_, err = function.ProcessBuiltinFunction(nil, nil, call())
	require.NoError(t, err)
	require.Equal(t, root, n.root())
	require.Len(t, source.asked, asked)

	// A shard that is not sealed gives no quiescence, with a source or without.
	open := shards[0]
	other := open.withSetup()
	require.NoError(t, other.SetQuiescenceSource(&sp238SEffects{root: bytes.Clone(common.EmptyTrieHash)}))
	open.refused("not sealed", other.Function(), sp238SCall(open.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent))
}

// A native save that fails refuses the call at whichever write it meets, and
// the call's containment returns the store to where the call found it.
func TestQualSP238SShardCallsRefuseWhenTheStoreRefusesASave(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	failure := errors.New("native save refused")
	ready := sp238SReady(t, ceb)
	setup := n.withSetup()
	require.NoError(t, setup.SetQuiescenceSource(&sp238SEffects{root: bytes.Clone(common.EmptyTrieHash)}))
	function := setup.Function()
	function.SetNewGasConfig(nil)

	n.store.saveErr = failure
	root := n.root()
	_, err := function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", ready))
	require.ErrorIs(t, err, failure)
	require.ErrorIs(t, err, ErrSetupShard)
	require.Equal(t, root, n.root())
	n.store.saveErr = nil
	_, err = function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", ready))
	require.NoError(t, err)

	quiescent := sp238SSeal(t, n, ceb)
	n.store.saveErr = failure
	_, err = function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent))
	require.ErrorIs(t, err, failure)
	require.Empty(t, n.value(append([]byte(convergenceAckPrefix), blake2b.NewBlake2b().Compute(string(quiescent))...)))
	n.store.saveErr = nil
	_, err = function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent))
	require.NoError(t, err)
}

// faultedUntilDone runs the call with the n-th data read (or account load)
// of the shard's store failing, for n = 1, 2, ... until a run meets no fault.
// Every faulted run is refused and leaves the store as it was; the run
// without a fault succeeds. It returns the number of faulted runs.
func (n *sp238SNode) faultedUntilDone(loads bool, function vmcommon.BuiltinFunction, input func() *vmcommon.ContractCallInput) int {
	n.t.Helper()
	native := n.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected store fault")}
	n.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { n.store.AccountsAdapter = native }()
	for at := 1; ; at++ {
		require.Less(n.t, at, 2000)
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
		if loads {
			fault.failRead, fault.failLoad = 0, at
		}
		root, journal := n.root(), n.store.JournalLen()
		_, err := function.ProcessBuiltinFunction(nil, nil, input())
		hit := fault.reads >= at
		if loads {
			hit = fault.loads >= at
		}
		if !hit {
			require.NoError(n.t, err, "the run that meets no fault")
			return at - 1
		}
		require.Error(n.t, err, "fault %d", at)
		require.Equal(n.t, root, n.root(), "fault %d", at)
		require.Equal(n.t, journal, n.store.JournalLen(), "fault %d", at)
		// Round 57: the same position with a missing trie node.
		r57RerunMissing(n.t, fault, loads, at, func() error {
			_, e := function.ProcessBuiltinFunction(nil, nil, input())
			return e
		}, "shard setup call")
		require.Equal(n.t, root, n.root(), "fault %d", at)
		require.Equal(n.t, journal, n.store.JournalLen(), "fault %d", at)
	}
}

// Every data read and every account load of a readiness call and of a
// quiescence call fails in turn: the call is refused and nothing of it stays.
func TestQualSP238SShardCallsRefuseOnEveryStoreFault(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	ready := sp238SReady(t, ceb)
	origin := ceb.body.supplyOriginShard
	for i, loads := range []bool{false, true} {
		n := shards[(origin+uint32(i))%3]
		setup := n.withSetup()
		require.NoError(t, setup.SetQuiescenceSource(&sp238SEffects{root: bytes.Clone(common.EmptyTrieHash)}))
		function := setup.Function()
		faults := n.faultedUntilDone(loads, function, func() *vmcommon.ContractCallInput {
			return sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", ready)
		})
		require.Greater(t, faults, 10, "readiness, loads=%v", loads)
		quiescent := sp238SSeal(t, n, ceb)
		faults = n.faultedUntilDone(loads, function, func() *vmcommon.ContractCallInput {
			return sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent)
		})
		require.Greater(t, faults, 5, "quiescence, loads=%v", loads)
	}
}

// sp238SWritableFaultStore is Lane H's fault store for calls that also write:
// a save hands the native store the native account, not the counting wrapper.
type sp238SWritableFaultStore struct{ *sp238FaultStore }

func (s *sp238SWritableFaultStore) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp238FaultAccount); ok {
		account = wrapped.UserAccountHandler
	}
	return s.sp238FaultStore.AccountsAdapter.SaveAccount(account)
}

// The quiescence producer over the real accumulator of the shard: while one
// effect of the token is open on the shard the phase is refused; when the
// effect is terminal the shard commits to count 0 and the empty root. An
// effect cannot be added behind the seal, so the zero stays true.
func TestQualSP238SShardQuiescenceOverTheRealAccumulator(t *testing.T) {
	h := blake2b.NewBlake2b()
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[1]
	effects := sp238SEffects2(t, n.store)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: h,
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: effects})
	require.NoError(t, err)
	require.NoError(t, setup.SetHeaderTimeSource(n.hook))
	require.NoError(t, setup.SetQuiescenceSource(effects))
	function := setup.Function()
	token := []byte(sp238SToken)

	// Before the shard's initialization the token has no accumulator here.
	_, _, err = effects.Read(token)
	require.Error(t, err)
	require.Error(t, effects.Add(token, h.Compute("e"), h.Compute("c")))
	_, err = function.ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.NoError(t, effects.Add(token, h.Compute("e"), h.Compute("c")), "an effect opened during setup")

	quiescent := sp238SSeal(t, n, ceb)
	call := func() *vmcommon.ContractCallInput {
		return sp238SCall(n.shard, sp238SToken, 1, "DRWAQuiescenceAck", quiescent)
	}
	n.refused("one effect open", function, call())
	require.Error(t, effects.Add(token, h.Compute("f"), h.Compute("c")), "no effect starts behind the seal")
	require.NoError(t, effects.Remove(token, h.Compute("e"), h.Compute("c")))
	_, err = function.ProcessBuiltinFunction(nil, nil, call())
	require.NoError(t, err)
	shard := binary.BigEndian.AppendUint32(nil, n.shard)
	require.Equal(t, h.Compute(string(qualRecordFrame(quiescent, shard, token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8), common.EmptyTrieHash))),
		n.value(append([]byte(setupQuiescenceStatePrefix), h.Compute(string(quiescent))...)))

	// A token whose accumulator is missing on a sealed shard gives no
	// quiescence: an absent record is not zero.
	m := shards[2]
	other := sp238SEffects2(t, m.store)
	bare, err := NewSetupShard(ArgsSetupShard{Accounts: m.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: h,
		Coordinator: m.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: m.gate, Effects: other})
	require.NoError(t, err)
	require.NoError(t, bare.SetHeaderTimeSource(m.hook))
	require.NoError(t, bare.SetQuiescenceSource(other))
	_, err = bare.Function().ProcessBuiltinFunction(nil, nil, sp238SCall(m.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	sealed := sp238SSeal(t, m, ceb)
	m.put(append([]byte(openEffectsPrefix), qualRecordFrame(token)...), nil)
	m.refused("no accumulator record", bare.Function(), sp238SCall(m.shard, sp238SToken, 1, "DRWAQuiescenceAck", sealed))
}

// The quiescence commitment against the known answers of the second
// implementation (testdata/sp2_38_open_effect_vectors.py).
func TestQualSP238SQuiescenceItemKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_open_effect_vectors.json")
	require.NoError(t, err)
	var v sp238SEffectVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	codec := sp238SCodec(t, qualRegistrationStore(t, 0))
	for shard, want := range map[uint32]string{0: "0", 2: "2"} {
		key, value, err := setupQuiescenceStateItem(codec, sp238SUnhex(t, v.QuiescenceBinding), shard, []byte(v.Token), 1, 0, common.EmptyTrieHash)
		require.NoError(t, err)
		require.Equal(t, sp238SUnhex(t, v.Quiescence[want].Key), key)
		require.Equal(t, sp238SUnhex(t, v.Quiescence[want].Value), value)
	}
}
