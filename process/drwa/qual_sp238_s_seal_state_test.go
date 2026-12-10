package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// sp238SSealOwner is the shard's real seal owner over the node's store, with
// the given setup source (nil: none).
func sp238SSealOwner(t *testing.T, n *sp238SNode, source SetupReadinessSource) *LifecycleSeal {
	t.Helper()
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Shard: n.shard, Shards: 3, RecordBytes: 4096, Dependencies: n.gate})
	require.NoError(t, err)
	if source != nil {
		require.NoError(t, seal.SetSetupReadiness(source))
	}
	return seal
}

func sp238SSealBinding(t *testing.T, ceb *sp238CEB) []byte {
	return sp238SBinding(ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", ceb.commitment(t))
}

func sp238SSealStateKey() []byte {
	return append([]byte("E"+"LRONDDRWA@setupSealState@"), qualRecordFrame([]byte(sp238SToken))...)
}

// sp238SMadeReady runs the readiness call on the node through its own owner.
func sp238SMadeReady(t *testing.T, n *sp238SNode, ceb *sp238CEB) {
	t.Helper()
	_, err := n.withSetup().Function().ProcessBuiltinFunction(nil, nil, sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
}

// A shard that applies the setup seal commits, in the seal's journal, to the
// SupplyState and PositionTrackingState it then holds: one item per token,
// its value over the seal's binding, the shard and the two records' hashes.
// The same seal again asks the setup owner nothing and leaves the item, even
// when the local state has changed since.
func TestQualSP238SShardAttestsItsStateWhenItSeals(t *testing.T) {
	h := blake2b.NewBlake2b()
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		t.Run(plan, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, plan)
			binding := sp238SSealBinding(t, ceb)
			for _, n := range shards {
				sp238SMadeReady(t, n, ceb)
				require.Empty(t, n.value(sp238SSealStateKey()))
				var supply, positions []byte
				if n.shard == ceb.body.supplyOriginShard {
					supply = sp238SSupplyRecord(ceb)
				}
				if plan == "preserve-and-close" {
					positions = sp238SPositionRecord(ceb)
				}

				seal := sp238SSealOwner(t, n, n.withSetup())
				// The same valid seal inputs cannot select a nonce-local lifecycle.
				for _, token := range sp235Qualified(ceb.body.token) {
					root, journal := qualSP224State(t, n.store)
					root = bytes.Clone(root)
					applied, err := seal.Apply(token, 1, "SETUP_SEALED", binding)
					require.ErrorIs(t, err, ErrLifecycleSeal)
					require.False(t, applied)
					after, afterJournal := qualSP224State(t, n.store)
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
				}
				applied, err := seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
				require.NoError(t, err, "shard %d", n.shard)
				require.True(t, applied)
				item := h.Compute(string(qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, n.shard),
					sp238SHashOrNone(supply), sp238SHashOrNone(positions))))
				require.Equal(t, item, n.value(sp238SSealStateKey()), "shard %d", n.shard)
				require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"), n.value(sp238SLifecycleKey(sp238SToken)))

				// A repeat: nothing changes, the first item stands although the
				// state the owner would now read is another.
				if plan == "preserve-and-close" {
					n.put(sp238SOuterKey(positionTrackingPrefix, sp238SToken), nil)
				}
				root := n.root()
				applied, err = seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
				require.NoError(t, err)
				require.False(t, applied)
				require.Equal(t, root, n.root())
				require.Equal(t, item, n.value(sp238SSealStateKey()))
			}
		})
	}
}

// A shard whose local state is not what its current CEB requires does not
// seal: its lifecycle record stays SETUP and nothing is written. For the
// PositionTrackingState that is Part A L2456-2458; for the SupplyState it is
// stricter than that clause at the seal and granted by owner entry 109.
// Once the state is as required again the same seal is applied.
func TestQualSP238SShardWithNonConformingStateDoesNotSeal(t *testing.T) {
	supplyKey, positionKey := sp238SOuterKey(supplyStatePrefix, sp238SToken), sp238SOuterKey(positionTrackingPrefix, sp238SToken)
	type damage struct {
		name   string
		plan   string
		origin bool // on the supply-origin shard, or on another
		key    []byte
		value  func(ceb *sp238CEB) []byte
	}
	supplyWith := func(change func(fields [][]byte)) func(*sp238CEB) []byte {
		return func(ceb *sp238CEB) []byte {
			fields := [][]byte{{0, 0, 0, 1}, ceb.body.token, {0, 0, 0, 0}, ceb.body.supplyOrigin,
				binary.BigEndian.AppendUint32(nil, ceb.body.supplyOriginShard), nil, nil, nil, make([]byte, 8)}
			change(fields)
			return qualRecordFrame(fields...)
		}
	}
	positionsWith := func(change func(fields [][]byte)) func(*sp238CEB) []byte {
		return func(ceb *sp238CEB) []byte {
			fields := [][]byte{{0, 0, 0, 1}, ceb.body.token, {0, 0, 0, 0}, {1}, common.EmptyTrieHash, nil, make([]byte, 8)}
			change(fields)
			return qualRecordFrame(fields...)
		}
	}
	none := func(*sp238CEB) []byte { return nil }
	cases := []damage{
		{"supply missing on the origin shard", "burn-and-retire", true, supplyKey, none},
		{"supply that does not decode", "burn-and-retire", true, supplyKey, func(*sp238CEB) []byte { return []byte("no record") }},
		{"supply of another token", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) { f[1] = []byte("OTHER-abcdef") })},
		{"supply of another family", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) { f[2] = []byte{0, 0, 0, 1} })},
		{"supply of another origin address", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) {
			other := append([]byte(nil), f[3]...)
			other[0] ^= 1
			f[3] = other
		})},
		{"supply of another origin shard", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) {
			f[4] = binary.BigEndian.AppendUint32(nil, binary.BigEndian.Uint32(f[4])+1)
		})},
		{"supply with more live than issued", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) { f[5], f[6] = []byte{1}, []byte{2} })},
		{"a fungible supply with a nonce root", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) { f[7] = common.EmptyTrieHash })},
		{"supply of another version", "burn-and-retire", true, supplyKey, supplyWith(func(f [][]byte) { f[0] = []byte{0, 0, 0, 2} })},
		{"a supply record on a shard that is not the origin", "burn-and-retire", false, supplyKey, supplyWith(func([][]byte) {})},
		{"positions missing under preserve-and-close", "preserve-and-close", false, positionKey, none},
		{"positions that do not decode", "preserve-and-close", false, positionKey, func(*sp238CEB) []byte { return []byte("no record") }},
		{"positions of another token", "preserve-and-close", false, positionKey, positionsWith(func(f [][]byte) { f[1] = []byte("OTHER-abcdef") })},
		{"positions of another family", "preserve-and-close", false, positionKey, positionsWith(func(f [][]byte) { f[2] = []byte{0, 0, 0, 1} })},
		{"positions not initialized", "preserve-and-close", false, positionKey, positionsWith(func(f [][]byte) { f[3] = []byte{0} })},
		{"positions with a quantity under the empty root", "preserve-and-close", false, positionKey, positionsWith(func(f [][]byte) { f[5] = []byte{1} })},
		{"positions with another root and no quantity", "preserve-and-close", false, positionKey,
			positionsWith(func(f [][]byte) { f[4] = blake2b.NewBlake2b().Compute("a root") })},
		{"positions under preserve-and-close missing on the origin shard", "preserve-and-close", true, positionKey, none},
		{"a position record under burn-and-retire", "burn-and-retire", false, positionKey, positionsWith(func([][]byte) {})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, c.plan)
			var n *sp238SNode
			for _, candidate := range shards {
				if (candidate.shard == ceb.body.supplyOriginShard) == c.origin {
					n = candidate
					break
				}
			}
			require.NotNil(t, n)
			sp238SMadeReady(t, n, ceb)
			held := n.value(c.key)
			binding := sp238SSealBinding(t, ceb)
			require.False(t, sp238SSameVerdict("as the product's readiness left it", n, ceb, ceb.body.token, 1, binding))
			n.put(c.key, c.value(ceb))
			// The existing reader refuses this state, and so does the owner.
			require.True(t, sp238SSameVerdict(c.name, n, ceb, ceb.body.token, 1, binding))

			seal := sp238SSealOwner(t, n, n.withSetup())
			root, journal := n.root(), n.store.JournalLen()
			applied, err := seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
			require.ErrorIs(t, err, ErrLifecycleSeal)
			require.ErrorIs(t, err, ErrSetupShard, "the setup owner refused")
			require.False(t, applied)
			require.Equal(t, journal, n.store.JournalLen(), "nothing written, with no revert")
			require.Equal(t, root, n.root())
			require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP"), n.value(sp238SLifecycleKey(sp238SToken)))
			require.Empty(t, n.value(sp238SSealStateKey()))
			require.Empty(t, n.value(append([]byte(lifecycleSealAckPrefix), qualRecordFrame([]byte(sp238SToken), []byte("SETUP_SEALED"))...)))

			// A refusal is not final: the state as required again, the seal applies.
			n.put(c.key, held)
			require.False(t, sp238SSameVerdict("repaired", n, ceb, ceb.body.token, 1, binding))
			applied, err = seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
			require.NoError(t, err)
			require.True(t, applied)
		})
	}
}

// sp238SSealSource is a setup source that answers with what the test gives.
type sp238SSealSource struct {
	key, value []byte
	err        error
	asked      int
}

func (s *sp238SSealSource) VerifySetupReadiness([]byte, uint64) error { return nil }
func (s *sp238SSealSource) SealStateItem([]byte, uint64, []byte) ([]byte, []byte, error) {
	s.asked++
	return s.key, s.value, s.err
}
func (s *sp238SSealSource) IsInterfaceNil() bool { return s == nil }

// The seal owner's side of the same rule: without a setup source no shard
// applies the setup seal; a source's refusal, an empty item and a key outside
// the setup owner's prefix are refused before any write.
func TestQualSP238SSetupSealNeedsTheSetupOwnersItem(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	sp238SMadeReady(t, n, ceb)
	binding := sp238SSealBinding(t, ceb)
	refused := func(label string, seal *LifecycleSeal) error {
		root, journal := n.root(), n.store.JournalLen()
		applied, err := seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
		require.ErrorIs(t, err, ErrLifecycleSeal, label)
		require.False(t, applied, label)
		require.Equal(t, journal, n.store.JournalLen(), label)
		require.Equal(t, root, n.root(), label)
		return err
	}
	refused("no setup source", sp238SSealOwner(t, n, nil))

	good := sp238SSealStateKey()
	failure := errors.New("the state is not attested")
	for label, source := range map[string]*sp238SSealSource{
		"the source refuses":                  {key: good, value: []byte("v"), err: failure},
		"no key":                              {value: []byte("v")},
		"no value":                            {key: good},
		"a key outside the setup prefix":      {key: sp238SLifecycleKey(sp238SToken), value: []byte("v")},
		"the acknowledgement's key":           {key: append([]byte(lifecycleSealAckPrefix), qualRecordFrame([]byte(sp238SToken), []byte("SETUP_SEALED"))...), value: []byte("v")},
		"a key that only contains the prefix": {key: append([]byte("x"), good...), value: []byte("v")},
	} {
		err := refused(label, sp238SSealOwner(t, n, source))
		require.Equal(t, 1, source.asked, label)
		if source.err != nil {
			require.ErrorIs(t, err, failure, label)
		}
	}

	// With an item the seal applies and writes exactly what it was given.
	source := &sp238SSealSource{key: good, value: []byte("the item")}
	seal := sp238SSealOwner(t, n, source)
	applied, err := seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, []byte("the item"), n.value(good))
	// A repeat does not ask the source.
	_, err = seal.Apply(ceb.body.token, 1, "SETUP_SEALED", binding)
	require.NoError(t, err)
	require.Equal(t, 1, source.asked)
}

// The setup owner's answer asked directly, as the seal owner asks it: on a
// ready shard it is the item and nothing is written; it refuses what cannot
// be a seal's question, a shard that is past SETUP, and an owner without the
// block's time source.
func TestQualSP238SSealStateItemAskedDirectly(t *testing.T) {
	h := blake2b.NewBlake2b()
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	sp238SMadeReady(t, n, ceb)
	binding := sp238SSealBinding(t, ceb)
	token := []byte(sp238SToken)
	setup := n.withSetup()

	root, journal := n.root(), n.store.JournalLen()
	key, value, err := setup.SealStateItem(token, 1, binding)
	require.NoError(t, err)
	require.Equal(t, sp238SSealStateKey(), key)
	require.Equal(t, h.Compute(string(qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, n.shard),
		h.Compute(string(sp238SSupplyRecord(ceb))), h.Compute(string(sp238SPositionRecord(ceb)))))), value)
	require.Equal(t, journal, n.store.JournalLen(), "the source only reads")
	require.Equal(t, root, n.root())

	refused := func(label string, owner *SetupShard, token []byte, epoch uint64, binding []byte) {
		t.Helper()
		key, value, err := owner.SealStateItem(token, epoch, binding)
		require.ErrorIs(t, err, ErrSetupShard, label)
		require.Nil(t, key, label)
		require.Nil(t, value, label)
		require.Equal(t, journal, n.store.JournalLen(), label)
	}
	refused("no owner", nil, token, 1, binding)
	refused("epoch zero", setup, token, 0, binding)
	refused("what is no token", setup, []byte("token"), 1, binding)
	refused("a token longer than the bound", setup, append(bytes.Repeat([]byte("A"), 5000), []byte("-abcdef")...), 1, binding)
	refused("no binding", setup, token, 1, nil)
	refused("another CEB epoch than the shard's current one", setup, token, 2, binding)
	refused("a token the shard holds no CEB of", setup, []byte("OTHER-abcdef"), 1, binding)
	refused("bytes that are no binding", setup, token, 1, []byte{0xff})
	refused("the readiness phase's binding", setup, token, 1, sp238SReady(t, ceb))
	refused("the quiescence phase's binding", setup, token, 1, sp238SBinding(ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", ceb.commitment(t)))
	refused("a seal binding over another CEB hash", setup, token, 1, sp238SSealBinding(t, sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", nil)))
	bare, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: h,
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
	require.NoError(t, err)
	// The owner's read needs no block time source (the reader does: see
	// TestQualSP238SSealTimeReadAgainstTheReader).
	key, value, err = bare.SealStateItem(token, 1, binding)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	require.NotEmpty(t, value)

	// A shard that is past SETUP has no seal to attest for.
	applied, err := sp238SSealOwner(t, n, setup).Apply(token, 1, "SETUP_SEALED", binding)
	require.NoError(t, err)
	require.True(t, applied)
	journal = n.store.JournalLen()
	refused("a sealed shard", setup, token, 1, binding)

	// A token that is not Active on this shard.
	_, other, others := sp238SShards(t, "burn-and-retire")
	m := others[0]
	sp238SMadeReady(t, m, other)
	activation := append([]byte(registrationActivationPrefix), token...)
	held := m.value(activation)
	require.NotEmpty(t, held)
	m.put(activation, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Registered"), sp226Hash([]byte("readiness"))))
	_, _, err = m.withSetup().SealStateItem(token, 1, sp238SSealBinding(t, other))
	require.ErrorIs(t, err, ErrSetupShard, "a token that is not Active")
	m.put(activation, held)
	_, _, err = m.withSetup().SealStateItem(token, 1, sp238SSealBinding(t, other))
	require.NoError(t, err, "the control: Active again")
}

// sp238SReaderHost is the host with which the TEST runs the existing
// local-state reader as the oracle of the seal-time read: the view must be of
// exactly the token, CEB epoch and CEB hash asked for.
type sp238SReaderHost struct {
	token   []byte
	epoch   uint64
	cebHash []byte
}

func (h *sp238SReaderHost) IsInterfaceNil() bool { return h == nil }
func (h *sp238SReaderHost) VerifyLocalSetupState(_ *HeaderTimeContext, view lifecycleReadView, _, _ []byte) error {
	if !bytes.Equal(view.token, h.token) || view.cebEpoch != h.epoch || !bytes.Equal(view.cebHash, h.cebHash) {
		return errSetupLocalState
	}
	return nil
}

// sp238SReaderVerdict is what the existing local-state reader
// (withInitializedState, with everything the lifecycle reader beneath it
// verifies) says of the shard's state for a seal of token under epoch and
// cebHash: an error, or the two records it read. It is the oracle the
// setup owner's own seal-time read is compared with, state by state.
func sp238SReaderVerdict(n *sp238SNode, token []byte, epoch uint64, cebHash []byte) (supply, positions []byte, err error) {
	n.t.Helper()
	setup := n.withSetup()
	context, err := setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return nil, nil, err
	}
	boundary, _, local, err := setup.localState(&sp238SReaderHost{token: token, epoch: epoch, cebHash: cebHash})
	require.NoError(n.t, err)
	err = boundary.executeOwned(func(*rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, e := local.withInitializedState(context, token, epoch, cebHash, func(view lifecycleReadView, state localSetupState) (*vmcommon.VMOutput, error) {
			if view.lifecycle != "SETUP" || view.activation != "Active" {
				return nil, ErrSetupShard
			}
			supply, positions = state.supplyRaw, state.positionRaw
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		})
		return nil, e
	})
	return supply, positions, err
}

// sp238SSameVerdict requires the setup owner's seal-time read and the reader
// to agree on the shard's state as it is now: both refuse, or both accept and
// the owner's item commits exactly the records the reader read.
func sp238SSameVerdict(label string, n *sp238SNode, ceb *sp238CEB, token []byte, epoch uint64, binding []byte) (refused bool) {
	n.t.Helper()
	supply, positions, reader := sp238SReaderVerdict(n, token, epoch, ceb.hash)
	key, value, owner := n.withSetup().SealStateItem(token, epoch, binding)
	require.Equal(n.t, reader != nil, owner != nil, "%s: the reader says %v, the owner says %v", label, reader, owner)
	if owner != nil {
		require.ErrorIs(n.t, owner, ErrSetupShard, label)
		return true
	}
	h := blake2b.NewBlake2b()
	require.Equal(n.t, append([]byte("E"+"LRONDDRWA@setupSealState@"), qualRecordFrame(token)...), key, label)
	require.Equal(n.t, h.Compute(string(qualRecordFrame(binding, binary.BigEndian.AppendUint32(nil, n.shard), sp238SHashOrNone(supply), sp238SHashOrNone(positions)))),
		value, label)
	return false
}

// The rules the metachain applies to the two records a shard attests, as a
// table over both closure plans and the two kinds of shard: the SupplyState
// exactly on the supply-origin shard and bound to the view, the
// PositionTrackingState exactly under preserve-and-close and bound to it.
func TestQualSP238SAttestedLocalStateRules(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	records, err := newRootLeafRecords(sp238SCodec(t, shards[0].store), 32)
	require.NoError(t, err)
	origin := ceb.body.supplyOriginShard
	other := (origin + 1) % 3
	supply, positions := sp238SSupplyRecord(ceb), sp238SPositionRecord(ceb)
	view := func(plan string) lifecycleReadView {
		return lifecycleReadView{token: ceb.body.token, tokenType: ceb.body.tokenType, supplyOrigin: ceb.body.supplyOrigin,
			supplyOriginShard: origin, closurePlan: []byte(plan)}
	}
	preserve, burn := view("preserve-and-close"), view("burn-and-retire")
	foreignToken := qualRecordFrame([]byte{0, 0, 0, 1}, []byte("OTHER-abcdef"), []byte{0, 0, 0, 0}, []byte{1}, common.EmptyTrieHash, nil, make([]byte, 8))

	require.NoError(t, attestedLocalState(records, preserve, origin, supply, positions))
	require.NoError(t, attestedLocalState(records, preserve, other, nil, positions))
	require.NoError(t, attestedLocalState(records, burn, origin, supply, nil))
	require.NoError(t, attestedLocalState(records, burn, other, nil, nil))
	for label, refusal := range map[string]error{
		"no records owner":                              attestedLocalState(nil, burn, other, nil, nil),
		"the origin shard without a SupplyState":        attestedLocalState(records, burn, origin, nil, nil),
		"the origin shard with bytes that are none":     attestedLocalState(records, burn, origin, []byte("no record"), nil),
		"a SupplyState on another shard":                attestedLocalState(records, burn, other, supply, nil),
		"preserve-and-close without a tracking state":   attestedLocalState(records, preserve, other, nil, nil),
		"preserve-and-close, origin, no tracking state": attestedLocalState(records, preserve, origin, supply, nil),
		"a tracking state of another token":             attestedLocalState(records, preserve, other, nil, foreignToken),
		"a tracking state that is none":                 attestedLocalState(records, preserve, other, nil, []byte("no record")),
		"burn-and-retire with a tracking state":         attestedLocalState(records, burn, other, nil, positions),
		"a plan that is neither, with a tracking state": attestedLocalState(records, view("another plan"), other, nil, positions),
	} {
		require.ErrorIs(t, refusal, errSetupLocalState, label)
	}
	unknown := burn
	unknown.tokenType = 99
	require.ErrorIs(t, attestedLocalState(records, unknown, other, nil, nil), errSetupLocalState, "a family that is none of the token families")
}

// The setup owner's seal-time read against the existing reader, outcome by
// outcome, over states of the token's own records beside the two local
// records: the activation record, the lifecycle record, the current CEB
// pointer and body, the supply origin the CEB names. Then the three states in
// which the two differ, each with the reason.
func TestQualSP238SSealTimeReadAgainstTheReader(t *testing.T) {
	h := blake2b.NewBlake2b()
	token := []byte(sp238SToken)
	activationKey := append([]byte(registrationActivationPrefix), token...)
	lifecycleKey := sp238SLifecycleKey(sp238SToken)
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)
	bodyKey := append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, []byte{0, 0, 0, 0, 0, 0, 0, 1})...)
	activation := func(state string) []byte {
		return qualRecordFrame(token, sp226Hash([]byte("intent")), []byte(state), sp226Hash([]byte("readiness")))
	}
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		_, ceb, shards := sp238SShards(t, plan)
		binding := sp238SSealBinding(t, ceb)
		for _, n := range shards {
			sp238SMadeReady(t, n, ceb)
			label := func(name string) string { return plan + ", shard " + string(rune('0'+n.shard)) + ": " + name }
			require.False(t, sp238SSameVerdict(label("ready"), n, ceb, token, 1, binding))
			for name, damage := range map[string]struct {
				key   []byte
				value []byte
			}{
				"no activation record":                      {activationKey, nil},
				"an activation record that does not decode": {activationKey, []byte("no record")},
				"activation of another token":               {activationKey, qualRecordFrame([]byte("OTHER-abcdef"), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))},
				"activation WindDownDeny":                   {activationKey, activation("WindDownDeny")},
				"activation of a state that is none":        {activationKey, activation("Registered")},
				"an Active record of three fields":          {activationKey, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"))},
				"an Active record of five fields":           {activationKey, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")), []byte("more"))},
				"an activation record over the bound":       {activationKey, bytes.Repeat([]byte{1}, 4097)},
				"a lifecycle record over the bound":         {lifecycleKey, bytes.Repeat([]byte{1}, 4097)},
				"a pointer over the bound":                  {pointerKey, bytes.Repeat([]byte{1}, 4097)},
				"a body over the bound":                     {bodyKey, bytes.Repeat([]byte{1}, 4097)},
				"a lifecycle record that does not decode":   {lifecycleKey, []byte("no record")},
				"a pointer that does not decode":            {pointerKey, []byte("no pointer")},
				"no lifecycle record":                       {lifecycleKey, nil},
				"lifecycle of another epoch":                {lifecycleKey, sp238SLifecycle(sp238SToken, 2, "SETUP")},
				"lifecycle SETUP_SEALED":                    {lifecycleKey, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED")},
				"lifecycle OPEN":                            {lifecycleKey, sp238SLifecycle(sp238SToken, 1, "OPEN")},
				"lifecycle of another token":                {lifecycleKey, sp238SLifecycle("OTHER-abcdef", 1, "SETUP")},
				"no current CEB pointer":                    {pointerKey, nil},
				"a pointer to another epoch":                {pointerKey, qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 2}, ceb.hash)},
				"a pointer to another hash":                 {pointerKey, qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 1}, h.Compute("another CEB"))},
				"no CEB body":                               {bodyKey, nil},
				"a body that is not the pointer's":          {bodyKey, []byte("another body")},
				// A CEB of the format, of this token and epoch, that is not the
				// one the pointer names: only the hash tells it apart.
				"another CEB of the format under the key": {bodyKey, sp238NewCEB(t, sp238SToken, 1, plan, func(b *cebBody) {
					b.tokenType, b.supplyOrigin, b.supplyOriginShard = ceb.body.tokenType, ceb.body.supplyOrigin, ceb.body.supplyOriginShard
					b.programID = []byte("another programme")
				}).raw},
			} {
				held := n.value(damage.key)
				require.NotEmpty(t, held, label(name))
				n.put(damage.key, damage.value)
				require.True(t, sp238SSameVerdict(label(name), n, ceb, token, 1, binding), label(name))
				n.put(damage.key, held)
			}
			require.True(t, sp238SSameVerdict(label("another epoch asked"), n, ceb, token, 2, binding))
			require.False(t, sp238SSameVerdict(label("restored"), n, ceb, token, 1, binding))
		}
	}

	// WHERE THE TWO DIFFER. The reader verifies again what the seal owner has
	// verified in the same call before it asks the setup owner; the owner's
	// read does not. In each such state the SEAL is refused all the same, by
	// the seal owner's own check, before the setup owner is asked.
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	sp238SMadeReady(t, n, ceb)
	binding := sp238SSealBinding(t, ceb)
	differs := func(name string, key []byte) {
		held := n.value(key)
		require.NotEmpty(t, held, name)
		n.put(key, nil)
		_, _, reader := sp238SReaderVerdict(n, token, 1, ceb.hash)
		require.Error(t, reader, name+": the reader refuses")
		_, _, owner := n.withSetup().SealStateItem(token, 1, binding)
		require.NoError(t, owner, name+": the owner's read does not look at it")
		source := &sp238SSealSource{key: sp238SSealStateKey(), value: []byte("v")}
		root, journal := n.root(), n.store.JournalLen()
		applied, err := sp238SSealOwner(t, n, source).Apply(token, 1, "SETUP_SEALED", binding)
		// (With its own error: the member check's is ErrLifecycleSeal, the
		// dependency gate's is the gate's.)
		require.Error(t, err, name+": the seal owner refuses")
		require.NotErrorIs(t, err, ErrSetupShard, name)
		require.False(t, applied, name)
		require.Zero(t, source.asked, name+": before the setup owner is asked")
		require.Equal(t, journal, n.store.JournalLen(), name)
		require.Equal(t, root, n.root(), name)
		n.put(key, held)
	}
	// 1. Membership: LifecycleSeal.Apply reads the shard's member item first.
	differs("the token is no member on this shard", shardMemberKey(token))
	// 2. A dependency of the current CEB: LifecycleSeal.verifyBinding asks the
	// shard's dependency gate for the CEB and its complete dependency set.
	materials := 0
	for _, reference := range ceb.references {
		key := append([]byte(currentLocalDependencyPrefix), qualRecordFrame(reference.Kind, reference.ID, reference.Version)...)
		if len(n.value(key)) != 0 {
			differs("a dependency's material is not in the shard's state", key)
			materials++
		}
	}
	require.Positive(t, materials)
	// 3. The block's time context. The reader answers only inside an
	// evaluated header of this shard; it compares the context's identity and
	// no time. The owner's read uses no context: outside an evaluated block
	// the reader cannot be asked at all and the owner answers as inside one.
	_, _, inside := n.withSetup().SealStateItem(token, 1, binding)
	require.NoError(t, inside)
}

// A current CEB whose fields the shard cannot hold state for gives no item:
// a closure plan that is neither of the two, a supply origin that is no
// address, or one that is not an address of the shard the CEB names.
func TestQualSP238SSealStateItemOverACEBItCannotServe(t *testing.T) {
	coord := sp238SCoordinator(t, core.MetachainShardId)
	home := coord.ComputeId(qualContainmentAddress)
	activation := qualRecordFrame([]byte(sp238SToken), sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness")))
	served := 0
	for label, change := range map[string]func(*cebBody){
		"the control: a CEB the shard serves":       func(*cebBody) {},
		"a closure plan that is neither":            func(b *cebBody) { b.closurePlan = []byte("another plan") },
		"a supply origin of another shard":          func(b *cebBody) { b.supplyOriginShard = (home + 1) % 3 },
		"a supply-origin shard that does not exist": func(b *cebBody) { b.supplyOriginShard = 7 },
		"a supply origin that is no address":        func(b *cebBody) { b.supplyOrigin = b.supplyOrigin[:31] },
		"a family that is none of the families":     func(b *cebBody) { b.tokenType = 99 },
	} {
		ceb := sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", func(b *cebBody) {
			b.tokenType = uint32(core.Fungible)
			b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), home
			change(b)
		})
		// A shard that is not the origin the CEB names holds neither record.
		// Malformed persisted data is a read-side fault fixture, never a
		// successful delivery through the protected writer.
		var n *sp238SNode
		switch label {
		case "a closure plan that is neither", "a supply origin that is no address":
			store := qualRegistrationStore(t, 0)
			gate := sp238Gate(t, store)
			writer := &sp226Node{t: t, store: store, gate: gate}
			requireReplicaRefusal(writer, label, func() error {
				hash, err := gate.installBody(ceb.body.token, ceb.body.epoch, ceb.raw)
				require.Nil(t, hash)
				return err
			})
			// The seal's independent refusal is still tested against corrupt
			// prestate, as in TestQualSP238GateWithTheCEBDecoder.
			canonical := sp238NewCEB(t, sp238SToken, 1, "burn-and-retire", func(b *cebBody) {
				b.tokenType = uint32(core.Fungible)
				b.supplyOrigin, b.supplyOriginShard = bytes.Clone(qualContainmentAddress), home
			})
			n = sp238SShard(t, (home+2)%3, canonical, activation)
			sp226Put(t, n.store, sp238SToken, 1, ceb.raw, nil, nil)
		default:
			n = sp238SShard(t, (home+2)%3, ceb, activation)
		}
		_, _, err := n.withSetup().SealStateItem([]byte(sp238SToken), 1, sp238SSealBinding(t, ceb))
		if label == "the control: a CEB the shard serves" {
			require.NoError(t, err, label)
			served++
			continue
		}
		require.ErrorIs(t, err, ErrSetupShard, label)
	}
	require.Equal(t, 1, served)
}

// Every data read and every account load of the seal's call on a shard with
// the real setup source fails in turn: the seal is refused and nothing of it
// stays; the run that meets no fault seals.
func TestQualSP238SSealRefusesOnEveryStoreFault(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	origin := ceb.body.supplyOriginShard
	binding := sp238SSealBinding(t, ceb)
	for i, loads := range []bool{false, true} {
		n := shards[(origin+uint32(i))%3]
		sp238SMadeReady(t, n, ceb)
		_, err := n.store.Commit()
		require.NoError(t, err)
		seal := sp238SSealOwner(t, n, n.withSetup())
		// The seal's call relies on the native processor to return a failed
		// call's journal; the wrapper does what the processor does.
		faults := n.faultedUntilDone(loads, &sp238SRevertingCall{BuiltinFunction: seal.Function(), node: n}, func() *vmcommon.ContractCallInput {
			return sp237Seal(n.shard, sp238SToken, 1, "SETUP_SEALED", binding)
		})
		require.Greater(t, faults, 5, "loads=%v", loads)
		require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"), n.value(sp238SLifecycleKey(sp238SToken)))
		require.NotEmpty(t, n.value(sp238SSealStateKey()))
	}
}

// Between the seal owner's own checks and the setup owner's read nothing is
// written and nothing else runs: when the source is asked, the journal is as
// long as it was when the seal's call began, and the functions of the path
// start no goroutine and wait on nothing.
func TestQualSP238SNothingRunsBetweenTheSealsChecksAndTheSourcesRead(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	sp238SMadeReady(t, n, ceb)
	_, err := n.store.Commit()
	require.NoError(t, err)
	source := &sp238SJournalAtAsk{node: n, key: sp238SSealStateKey(), value: []byte("v"), journal: -1}
	before, root := n.store.JournalLen(), n.root()
	applied, err := sp238SSealOwner(t, n, source).Apply(ceb.body.token, 1, "SETUP_SEALED", sp238SSealBinding(t, ceb))
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, before, source.journal, "no journal entry before the source is asked")
	require.Equal(t, root, source.root, "and the state is the one the call began with")

	files := token.NewFileSet()
	concurrent := map[string]bool{}
	for _, name := range []string{"lifecycleSeal.go", "setupShard.go", "setupLocalState.go"} {
		parsed, parseErr := parser.ParseFile(files, name, nil, parser.SkipObjectResolution)
		require.NoError(t, parseErr)
		for _, declaration := range parsed.Decls {
			function, isFunction := declaration.(*ast.FuncDecl)
			if !isFunction || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch node.(type) {
				case *ast.GoStmt, *ast.SelectStmt, *ast.SendStmt:
					concurrent[name+" "+function.Name.Name] = true
				}
				return true
			})
		}
	}
	for _, function := range []string{"lifecycleSeal.go Apply", "lifecycleSeal.go verifyBinding", "setupShard.go SealStateItem", "setupShard.go sealView",
		"setupShard.go heldRecords", "setupShard.go item", "setupLocalState.go attestedLocalState", "setupLocalState.go boundSupplyRecord",
		"setupLocalState.go boundPositionRecord"} {
		require.False(t, concurrent[function], function)
	}
}

// sp238SRevertingCall returns the store to where a failed call found it, as
// the native processor does with a failed built-in call.
type sp238SRevertingCall struct {
	vmcommon.BuiltinFunction
	node *sp238SNode
}

func (c *sp238SRevertingCall) ProcessBuiltinFunction(sender, destination vmcommon.UserAccountHandler, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	snapshot := c.node.store.JournalLen()
	output, err := c.BuiltinFunction.ProcessBuiltinFunction(sender, destination, input)
	if err != nil {
		require.NoError(c.node.t, c.node.store.RevertToSnapshot(snapshot))
	}
	return output, err
}

// sp238SJournalAtAsk is a setup source that notes the store's journal length
// and root at the moment the seal owner asks it.
type sp238SJournalAtAsk struct {
	node       *sp238SNode
	key, value []byte
	journal    int
	root       []byte
}

func (s *sp238SJournalAtAsk) VerifySetupReadiness([]byte, uint64) error { return nil }
func (s *sp238SJournalAtAsk) SealStateItem([]byte, uint64, []byte) ([]byte, []byte, error) {
	s.journal, s.root = s.node.store.JournalLen(), s.node.root()
	return s.key, s.value, nil
}
func (s *sp238SJournalAtAsk) IsInterfaceNil() bool { return s == nil }

// The item's builder and the readers' construction at their own bounds: a
// token or a binding the frame cannot carry gives no item; the readers are
// not built for an owner without its time source, nor without a host.
func TestQualSP238SSealStateItemAndReadersAtTheirBounds(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	codec := sp238SCodec(t, n.store)
	binding := sp238SSealBinding(t, ceb)
	key, value, err := setupSealStateItem(codec, []byte(sp238SToken), binding, 0, nil, nil)
	require.NoError(t, err)
	require.Equal(t, sp238SSealStateKey(), key)
	require.Len(t, value, 32)
	long := bytes.Repeat([]byte{1}, 1<<20)
	_, _, err = setupSealStateItem(codec, long, binding, 0, nil, nil)
	require.Error(t, err, "a token the frame cannot carry")
	_, _, err = setupSealStateItem(codec, []byte(sp238SToken), long, 0, nil, nil)
	require.Error(t, err, "a binding the frame cannot carry")

	host := &sp238SReaderHost{token: []byte(sp238SToken), epoch: 1, cebHash: ceb.hash}
	boundary, reader, local, err := n.withSetup().localState(host)
	require.NoError(t, err)
	require.NotNil(t, boundary)
	require.NotNil(t, reader)
	require.NotNil(t, local)
	_, _, _, err = n.withSetup().localState(nil)
	require.ErrorIs(t, err, errSetupLocalState, "no host")
	bare, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: n.coord, RecordBytes: 4096, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
	require.NoError(t, err)
	_, _, _, err = bare.localState(host)
	require.ErrorIs(t, err, errCurrentLifecycle, "an owner without its time source")
	// An owner whose record bound leaves no room for one dependency
	// reference: the dependency reader is not built.
	small, err := NewSetupShard(ArgsSetupShard{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Coordinator: n.coord, RecordBytes: 1, AmountBytes: 32, Dependencies: n.gate, Effects: sp238SEffects2(t, n.store)})
	if err == nil {
		require.NoError(t, small.SetHeaderTimeSource(n.hook))
		_, _, _, err = small.localState(host)
		require.Error(t, err, "a record bound of one byte")
		t.Logf("SP2-38_BOUNDS an owner with a record bound of one byte is constructed; its readers refuse with: %v", err)
	} else {
		t.Logf("SP2-38_BOUNDS an owner with a record bound of one byte is not constructed: %v", err)
	}
}
