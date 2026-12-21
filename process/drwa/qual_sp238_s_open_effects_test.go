package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

type sp238SEffectVectors struct {
	Token string `json:"token"`
	Steps []struct {
		Count   uint64 `json:"count"`
		Key     string `json:"key"`
		Record  string `json:"record"`
		Root    string `json:"root"`
		Members []struct {
			Effect     string `json:"effect"`
			Commitment string `json:"commitment"`
			Key        string `json:"key"`
		} `json:"members"`
	} `json:"steps"`
	QuiescenceBinding string `json:"quiescence_binding"`
	Quiescence        map[string]struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"quiescence"`
}

func sp238SUnhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	return raw
}

func sp238SEffects2(t *testing.T, store *qualNativeStore) *OpenEffects {
	t.Helper()
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.False(t, effects.IsInterfaceNil())
	return effects
}

// The accumulator against known answers computed outside the product
// (testdata/sp2_38_open_effect_vectors.py: its own framing, BLAKE2b-256 and
// XOR). The vector walks one token's set through seven states by additions
// and removals in different orders; after each step the stored record, every
// member item and the root are the vector's.
func TestQualSP238SOpenEffectsKnownAnswers(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_open_effect_vectors.json")
	require.NoError(t, err)
	var v sp238SEffectVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	require.Len(t, v.Steps, 7)
	store := qualRegistrationStore(t, 0)
	effects := sp238SEffects2(t, store)
	token := []byte(v.Token)
	require.NoError(t, effects.Initialize(token))
	held := map[string]string{}
	nonEmpty := 0
	for i, step := range v.Steps {
		want := map[string]string{}
		for _, m := range step.Members {
			want[m.Effect] = m.Commitment
		}
		for effect, commitment := range held {
			if _, stays := want[effect]; !stays {
				require.NoError(t, effects.Remove(token, sp238SUnhex(t, effect), sp238SUnhex(t, commitment)), "step %d", i)
				delete(held, effect)
			}
		}
		for _, m := range step.Members {
			if _, there := held[m.Effect]; !there {
				require.NoError(t, effects.Add(token, sp238SUnhex(t, m.Effect), sp238SUnhex(t, m.Commitment)), "step %d", i)
				held[m.Effect] = m.Commitment
			}
			require.Equal(t, sp238SUnhex(t, m.Commitment), qualRegistryValue(t, store, string(sp238SUnhex(t, m.Key))), "step %d member item", i)
		}
		require.Equal(t, sp238SUnhex(t, step.Record), qualRegistryValue(t, store, string(sp238SUnhex(t, step.Key))), "step %d record", i)
		// The count always; a root only for the empty set (owner decision
		// entry 77, D): for a non-empty set Read gives none and the
		// quiescence source refuses.
		count, root, err := effects.Read(token)
		require.NoError(t, err)
		require.Equal(t, step.Count, count, "step %d", i)
		quiescent, committed, err := effects.OpenEffects(token)
		if step.Count == 0 {
			require.NoError(t, err, "step %d", i)
			require.Zero(t, quiescent)
			require.Equal(t, common.EmptyTrieHash, root, "step %d root", i)
			require.Equal(t, root, committed, "step %d", i)
			require.Equal(t, sp238SUnhex(t, step.Root), root, "step %d root", i)
			continue
		}
		nonEmpty++
		require.Nil(t, root, "step %d: no root of a non-empty set", i)
		require.Empty(t, step.Root, "step %d: the vectors hold none either", i)
		require.ErrorIs(t, err, ErrOpenEffects, "step %d: a non-empty set is refused, never a value", i)
		require.Zero(t, quiescent)
		require.Nil(t, committed)
	}
	require.Equal(t, 5, nonEmpty, "the non-empty steps were exercised")
	// The empty set's root is the node's empty trie root.
	require.Equal(t, common.EmptyTrieHash, sp238SUnhex(t, v.Steps[0].Root))
	require.Equal(t, v.Steps[0].Record, v.Steps[6].Record, "the set emptied by removals is the initialized record")
}

// No missing-record-means-zero: a token without an accumulator on the node
// has no count, and nothing but Initialize touches it. Every other refusal
// writes nothing: a second Initialize, a duplicate effect, an unknown effect,
// another commitment, malformed arguments, a damaged record.
func TestQualSP238SOpenEffectsRefusals(t *testing.T) {
	h := blake2b.NewBlake2b()
	store := qualRegistrationStore(t, 0)
	effects := sp238SEffects2(t, store)
	token, other := []byte(sp238SToken), []byte("OTHER-abcdef")
	effect, commitment := h.Compute("effect"), h.Compute("commitment")
	root := func() []byte {
		r, err := store.RootHash()
		require.NoError(t, err)
		return r
	}
	refused := func(label string, err error, before []byte) {
		t.Helper()
		require.Error(t, err, label)
		require.Equal(t, before, root(), label)
	}

	before := root()
	_, _, err := effects.Read(token)
	refused("read without a record", err, before)
	refused("add without a record", effects.Add(token, effect, commitment), before)
	refused("remove without a record", effects.Remove(token, effect, commitment), before)
	refused("initialize what is no token", effects.Initialize([]byte("token")), before)
	refused("initialize a token over the bound", effects.Initialize(append(bytes.Repeat([]byte("A"), 5000), []byte("-abcdef")...)), before)

	require.NoError(t, effects.Initialize(token))
	before = root()
	refused("a second initialize", effects.Initialize(token), before)
	refused("another token still has none", effects.Add(other, effect, commitment), before)
	refused("no effect identifier", effects.Add(token, nil, commitment), before)
	refused("an effect identifier over the bound", effects.Add(token, make([]byte, 5000), commitment), before)
	refused("a commitment of another width", effects.Add(token, effect, commitment[:31]), before)
	refused("remove from the empty set", effects.Remove(token, effect, commitment), before)

	require.NoError(t, effects.Add(token, effect, commitment))
	before = root()
	refused("the same effect again", effects.Add(token, effect, commitment), before)
	refused("the same effect with another commitment", effects.Add(token, effect, h.Compute("x")), before)
	refused("remove with another commitment", effects.Remove(token, effect, h.Compute("x")), before)
	refused("remove an effect that is not in the set", effects.Remove(token, h.Compute("y"), commitment), before)
	refused("remove with a malformed commitment", effects.Remove(token, effect, nil), before)
	count, _, err := effects.Read(token)
	require.NoError(t, err)
	require.Equal(t, uint64(1), count)

	// Damaged records are no count.
	key := append([]byte(openEffectsPrefix), qualRecordFrame(token)...)
	good := qualRegistryValue(t, store, string(key))
	zero, one := make([]byte, 8), []byte{0, 0, 0, 0, 0, 0, 0, 1}
	for label, record := range map[string][]byte{
		"bytes that are no record":     {0xff},
		"another tag":                  qualRecordFrame([]byte("other"), token, one, h.Compute("v")),
		"another token's record":       qualRecordFrame([]byte(openEffectsTag), other, one, h.Compute("v")),
		"a count of seven bytes":       qualRecordFrame([]byte(openEffectsTag), token, one[1:], h.Compute("v")),
		"a set value of another width": qualRecordFrame([]byte(openEffectsTag), token, one, []byte("v")),
		"count zero with a set value":  qualRecordFrame([]byte(openEffectsTag), token, zero, h.Compute("v")),
	} {
		qualRecordPut(t, store, key, record)
		before = root()
		_, _, err = effects.Read(token)
		refused(label, err, before)
		refused(label+" (add)", effects.Add(token, h.Compute("z"), commitment), before)
		refused(label+" (remove)", effects.Remove(token, effect, commitment), before)
		refused(label+" (initialize)", effects.Initialize(token), before)
	}
	// A non-empty set whose value is all zero is NOT damage: the set value is
	// no binding commitment to a non-empty set, and members whose hashes
	// cancel can be constructed; refusing such a record would let whoever
	// constructs them make the token's accumulator unusable. The count
	// stands, and the record keeps working.
	qualRecordPut(t, store, key, qualRecordFrame([]byte(openEffectsTag), token, one, make([]byte, 32)))
	count, _, err = effects.Read(token)
	require.NoError(t, err)
	require.Equal(t, uint64(1), count)
	require.NoError(t, effects.Add(token, h.Compute("another effect"), commitment))
	require.NoError(t, effects.Remove(token, h.Compute("another effect"), commitment))
	// A count that does not match the members: the last removal would not
	// leave the empty value, and is refused.
	qualRecordPut(t, store, key, qualRecordFrame([]byte(openEffectsTag), token, one, h.Compute("not the member's contribution")))
	before = root()
	refused("a set value that is not the members'", effects.Remove(token, effect, commitment), before)
	// A full counter admits no further effect.
	qualRecordPut(t, store, key, qualRecordFrame([]byte(openEffectsTag), token, bytes.Repeat([]byte{0xff}, 8), h.Compute("v")))
	before = root()
	refused("a full counter", effects.Add(token, h.Compute("z"), commitment), before)
	qualRecordPut(t, store, key, good)
	require.NoError(t, effects.Remove(token, effect, commitment))

	// Construction.
	_, err = NewOpenEffects(ArgsOpenEffects{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: h, RecordBytes: 4096})
	require.ErrorIs(t, err, ErrOpenEffects)
	_, err = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: h})
	require.ErrorIs(t, err, ErrOpenEffects)
	_, err = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: sha256.NewSha256(), RecordBytes: 1 << 20})
	require.NoError(t, err, "a hasher of the trie's width")
	var none *OpenEffects
	require.True(t, none.IsInterfaceNil())
}

// The setup fence: while the node's lifecycle record of the token is
// SETUP_SEALED no effect is added, so a zero attested behind the seal stays
// true; effects still open terminalize. Before the seal and after OPEN
// effects are added as usual. A store that refuses a save refuses the
// operation, and a restart (a new owner over the committed store) continues
// from exactly the stored set.
func TestQualSP238SOpenEffectsFenceSaveFailureAndRestart(t *testing.T) {
	h := blake2b.NewBlake2b()
	store := qualRegistrationStore(t, 0)
	effects := sp238SEffects2(t, store)
	token := []byte(sp238SToken)
	a, b, c := h.Compute("a"), h.Compute("b"), h.Compute("c")
	require.NoError(t, effects.Initialize(token))
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP"))
	require.NoError(t, effects.Add(token, a, c))
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
	require.ErrorIs(t, effects.Add(token, b, c), ErrOpenEffects, "behind the seal")
	require.NoError(t, effects.Remove(token, a, c), "an open effect terminalizes behind the seal")
	count, root, err := effects.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), []byte{0xff})
	require.Error(t, effects.Add(token, b, c), "a lifecycle record that does not decode")
	qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "OPEN"))
	require.NoError(t, effects.Add(token, b, c))

	failure := errors.New("native save refused")
	// The owner neither commits nor reverts: the native call that carried the
	// refused operation is reverted by its own journal, as here.
	snapshot := store.JournalLen()
	store.saveErr = failure
	require.ErrorIs(t, effects.Add(token, a, c), failure)
	require.NoError(t, store.RevertToSnapshot(snapshot))
	require.ErrorIs(t, effects.Remove(token, b, c), failure)
	require.NoError(t, store.RevertToSnapshot(snapshot))
	store.saveErr = nil
	_, err = store.Commit()
	require.NoError(t, err)

	restarted := sp238SEffects2(t, store)
	count, _, err = restarted.Read(token)
	require.NoError(t, err)
	require.Equal(t, uint64(1), count)
	require.ErrorIs(t, restarted.Add(token, b, c), ErrOpenEffects, "the effect is still in the set after the restart")
	require.NoError(t, restarted.Remove(token, b, c))
	count, root, err = restarted.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
}

// Every data read and every account load of each accumulator operation fails
// in turn: the operation returns that failure, and the carrying journal,
// reverted as the native processor reverts a failed call, holds nothing of it.
func TestQualSP238SOpenEffectsRefuseOnEveryStoreFault(t *testing.T) {
	h := blake2b.NewBlake2b()
	token := []byte(sp238SToken)
	a, c := h.Compute("a"), h.Compute("c")
	for _, loads := range []bool{false, true} {
		store := qualRegistrationStore(t, 0)
		effects := sp238SEffects2(t, store)
		native := store.AccountsAdapter
		fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected store fault")}
		store.AccountsAdapter = &sp238SWritableFaultStore{fault}
		total := 0
		for _, operation := range []func() error{
			func() error { return effects.Initialize(token) },
			func() error { return effects.Add(token, a, c) },
			func() error { _, _, err := effects.Read(token); return err },
			func() error { return effects.Remove(token, a, c) },
		} {
			for at := 1; ; at++ {
				require.Less(t, at, 100)
				fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, at, 0
				if loads {
					fault.failRead, fault.failLoad = 0, at
				}
				root, err := store.RootHash()
				require.NoError(t, err)
				snapshot := store.JournalLen()
				err = operation()
				if (loads && fault.loads < at) || (!loads && fault.reads < at) {
					require.NoError(t, err)
					break
				}
				require.ErrorIs(t, err, fault.failure, "fault %d", at)
				require.NoError(t, store.RevertToSnapshot(snapshot))
				// Round 57: the same position with a missing trie node.
				r57RerunMissing(t, fault, loads, at, operation, "open effects")
				require.NoError(t, store.RevertToSnapshot(snapshot))
				after, rootErr := store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, root, after)
				total++
			}
		}
		require.GreaterOrEqual(t, total, 4, "loads=%v", loads)
		store.AccountsAdapter = native
	}
}

// A record bound too small for an item is an error, never a shortened item.
// For every record bound from 1 to 200 bytes the accumulator's operations and
// the setup half's item and digest forms are run: each either gives exactly
// what the amply bounded owner gives, or an error with nothing returned and
// nothing written.
func TestQualSP238SARecordBoundTooSmallIsAnErrorNotAShortenedItem(t *testing.T) {
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	token := []byte(sp238SToken)
	effect, commitment := sp226Hash([]byte("effect")), sp226Hash([]byte("commitment"))
	binding, hash := bytes.Repeat([]byte{7}, 90), sp226Hash([]byte("hash"))
	wide := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = wide.Close() })
	ample, err := newRegistrationRecords(wide, m, h, 4096)
	require.NoError(t, err)
	type form struct{ key, value []byte }
	forms := func(codec *registrationRecords) map[string]func() (form, error) {
		return map[string]func() (form, error){
			"the initialized item": func() (form, error) {
				k, v, e := setupInitializedItem(codec, token, 1, hash, []byte("supply"), nil)
				return form{k, v}, e
			},
			"the readiness state item": func() (form, error) {
				k, v, e := setupReadinessStateItem(codec, binding, 2, []byte("supply"), []byte("positions"), hash)
				return form{k, v}, e
			},
			"the quiescence state item": func() (form, error) {
				k, v, e := setupQuiescenceStateItem(codec, binding, 2, token, 1, 0, make([]byte, 32))
				return form{k, v}, e
			},
			"the transition digest": func() (form, error) {
				v, e := setupTransitionDigest(codec, []byte("domain"), token, 1, hash, "SETUP_SEALED")
				return form{nil, v}, e
			},
		}
	}
	wanted := map[string]form{}
	for label, run := range forms(ample) {
		wanted[label], err = run()
		require.NoError(t, err, label)
	}
	refusedForms, refusedOperations, complete := 0, 0, 0
	for bound := 1; bound <= 200; bound++ {
		store := qualRegistrationStore(t, 0)
		codec, codecErr := newRegistrationRecords(store, m, h, bound)
		require.NoError(t, codecErr)
		for label, run := range forms(codec) {
			got, e := run()
			if e != nil {
				refusedForms++
				require.Nil(t, got.key, "%s at bound %d", label, bound)
				require.Nil(t, got.value, "%s at bound %d", label, bound)
				continue
			}
			require.Equal(t, wanted[label], got, "%s at bound %d", label, bound)
		}

		effects, e := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: m, Hasher: h, RecordBytes: bound})
		require.NoError(t, e)
		failed := false
		for step, operation := range []func() error{
			func() error { return effects.Initialize(token) },
			func() error { return effects.Add(token, effect, commitment) },
			func() error { _, _, readErr := effects.Read(token); return readErr },
			func() error { return effects.Remove(token, effect, commitment) },
		} {
			snapshot := store.JournalLen()
			if e = operation(); e != nil {
				refusedOperations++
				failed = true
				// What a refused operation wrote is the carrying call's to
				// revert; after that nothing of it is in the state.
				require.NoError(t, store.RevertToSnapshot(snapshot), "bound %d step %d", bound, step)
				break
			}
		}
		if !failed {
			complete++
			require.Equal(t, qualRecordFrame([]byte(openEffectsTag), token, make([]byte, 8), make([]byte, 32)),
				qualRegistryValue(t, store, string(append([]byte(openEffectsPrefix), qualRecordFrame(token)...))), "bound %d: the emptied set", bound)
		}
		_ = store.Close()
	}
	require.NotZero(t, refusedForms)
	require.NotZero(t, refusedOperations)
	require.NotZero(t, complete, "the control: an ample bound completes every operation")
	t.Logf("bounds 1..200: %d refused forms, %d bounds refused an accumulator operation, %d completed all four", refusedForms, refusedOperations, complete)
}

// Every key write and every account save of an accumulator operation, failed
// one at a time by a fault store (Lane H's sp238FaultStore): the operation
// returns the store's failure, and with the journal returned to where the
// operation began — as the native call's own journal does — the accumulator
// reads as before. One pass with nothing selected counts the writes and
// saves of each operation; then one store per position.
func TestQualSP238SOpenEffectsRefuseOnEveryWriteAndSaveFault(t *testing.T) {
	h := blake2b.NewBlake2b()
	token := []byte(sp238SToken)
	a, b, c := h.Compute("a"), h.Compute("b"), h.Compute("c")
	failure := errors.New("the store refused")
	type world struct {
		store   *qualNativeStore
		effects *OpenEffects
		fault   *sp238FaultStore
	}
	build := func() *world {
		store := qualRegistrationStore(t, 0)
		qualRecordPut(t, store, sp238SLifecycleKey(sp238SToken), sp238SLifecycle(sp238SToken, 1, "SETUP"))
		fault, _ := sp238Faulted(store, failure)
		return &world{store: store, effects: sp238SEffects2(t, store), fault: fault}
	}
	operations := []struct {
		name    string
		prepare func(w *world)
		run     func(w *world) error
	}{
		{"initialize", func(*world) {}, func(w *world) error { return w.effects.Initialize(token) }},
		{"add", func(w *world) { require.NoError(t, w.effects.Initialize(token)) }, func(w *world) error { return w.effects.Add(token, a, c) }},
		{"remove", func(w *world) {
			require.NoError(t, w.effects.Initialize(token))
			require.NoError(t, w.effects.Add(token, a, c))
			require.NoError(t, w.effects.Add(token, b, c))
		}, func(w *world) error { return w.effects.Remove(token, a, c) }},
	}
	for _, operation := range operations {
		counted := build()
		operation.prepare(counted)
		writes, saves := counted.fault.writes, counted.fault.saves
		require.NoError(t, operation.run(counted), operation.name)
		writes, saves = counted.fault.writes-writes, counted.fault.saves-saves
		require.Positive(t, writes, operation.name)
		require.Positive(t, saves, operation.name)
		for position := 1; position <= writes+saves; position++ {
			w := build()
			operation.prepare(w)
			_, err := w.store.Commit()
			require.NoError(t, err)
			count, root, readErr := w.effects.Read(token)
			if position <= writes {
				w.fault.failWrite = w.fault.writes + position
			} else {
				w.fault.failSave = w.fault.saves + position - writes
			}
			snapshot := w.store.JournalLen()
			require.ErrorIs(t, operation.run(w), failure, "%s, position %d of %d writes and %d saves", operation.name, position, writes, saves)
			require.NoError(t, w.store.RevertToSnapshot(snapshot))
			w.fault.failWrite, w.fault.failSave = 0, 0
			after, rootAfter, afterErr := w.effects.Read(token)
			require.Equal(t, readErr, afterErr, "%s, position %d", operation.name, position)
			require.Equal(t, count, after, "%s, position %d", operation.name, position)
			require.Equal(t, root, rootAfter, "%s, position %d", operation.name, position)
			// The same operation then succeeds.
			require.NoError(t, operation.run(w), "%s, position %d", operation.name, position)
		}
		t.Logf("%s: %d key writes and %d account saves, each failed once", operation.name, writes, saves)
	}
}
