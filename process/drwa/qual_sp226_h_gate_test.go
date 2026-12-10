package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

const sp226Token = "TOKEN-abcdef"

type sp226Node struct {
	t       *testing.T
	store   *qualNativeStore
	gate    *LocalDependencyGate
	decoder *sp226Decoder
}

func sp226NodeNew(t *testing.T) *sp226Node {
	n := &sp226Node{t: t, store: qualRegistrationStore(t, 0)}
	n.gate, n.decoder = sp226Gate(t, n.store)
	return n
}

func (n *sp226Node) root() []byte {
	root, err := n.store.RootHash()
	require.NoError(n.t, err)
	return bytes.Clone(root)
}

// refused requires an error and no change of the node's state.
func (n *sp226Node) refused(label string, run func() error) {
	n.t.Helper()
	root, journal := n.root(), n.store.JournalLen()
	require.ErrorIs(n.t, run(), errCurrentLocalDependency, label)
	require.Equal(n.t, root, n.root(), label)
	require.Equal(n.t, journal, n.store.JournalLen(), label)
}

// unchanged requires success and no change of the node's state.
func (n *sp226Node) unchanged(label string, run func() error) {
	n.t.Helper()
	root, journal := n.root(), n.store.JournalLen()
	require.NoError(n.t, run(), label)
	require.Equal(n.t, root, n.root(), label)
	require.Equal(n.t, journal, n.store.JournalLen(), label)
}

// deliver installs the CEB of one epoch through the product writer: the
// dependencies in the given order, the body, then the pointer.
func (n *sp226Node) deliver(epoch uint64, references ...LocalDependencyReference) []byte {
	n.t.Helper()
	if len(references) == 0 {
		references = sp226References()
	}
	for _, r := range references {
		require.NoError(n.t, n.gate.installDependency(r, sp226Material(string(r.Kind))))
	}
	hash, err := n.gate.installBody([]byte(sp226Token), epoch, sp226Body(epoch, references...))
	require.NoError(n.t, err)
	require.NoError(n.t, n.gate.installCurrent([]byte(sp226Token), epoch, hash))
	return hash
}

// Replica order (Part A L5446-5447). A replica is written once under its
// identity: the same bytes again change nothing; other bytes under the same
// kind, identifier and version, or the same epoch, are refused; material that
// does not hash to its reference is refused. The current CEB moves to the
// next epoch only: an earlier epoch cannot come back, the same epoch cannot
// change its hash, a later epoch over a gap is not installed, and no pointer
// is installed before its body. Arrival order of the dependencies and the
// body does not matter; the pointer comes last.
func TestQualSP226ReplicaOrderAndExactness(t *testing.T) {
	n := sp226NodeNew(t)
	token := []byte(sp226Token)
	references := sp226References()
	authority, gas := references[0], references[1]
	material := sp226Material("authority")

	// Nothing is there yet: no pointer without a body, no check.
	body1 := sp226Body(1)
	hash1 := sp226Hash(body1)
	n.refused("a pointer before its body", func() error { return n.gate.installCurrent(token, 1, hash1) })
	n.refused("a check before anything arrived", func() error { return n.gate.VerifyCurrent(token, 1, hash1, sp226Commitment(references)) })

	// Dependencies, reordered: the second first.
	require.NoError(t, n.gate.installDependency(gas, sp226Material("gas-schedule")))
	n.refused("material that does not hash to its reference", func() error { return n.gate.installDependency(authority, []byte("another bundle")) })
	n.refused("empty material", func() error { return n.gate.installDependency(authority, nil) })
	for label, broken := range map[string]LocalDependencyReference{
		"no kind":       {nil, authority.ID, authority.Version, authority.Hash},
		"no identifier": {authority.Kind, nil, authority.Version, authority.Hash},
		"no version":    {authority.Kind, authority.ID, nil, authority.Hash},
		"no hash":       {authority.Kind, authority.ID, authority.Version, nil},
	} {
		n.refused("a reference with "+label, func() error { return n.gate.installDependency(broken, material) })
	}
	require.NoError(t, n.gate.installDependency(authority, material))
	n.unchanged("the same dependency again", func() error { return n.gate.installDependency(authority, material) })
	// The same kind, identifier and version with other bytes, correctly hashed.
	other := []byte("another bundle")
	n.refused("equal version, conflicting bytes", func() error {
		return n.gate.installDependency(LocalDependencyReference{authority.Kind, authority.ID, authority.Version, sp226Hash(other)}, other)
	})
	n.refused("material over the record bound", func() error {
		large := make([]byte, 4097)
		return n.gate.installDependency(LocalDependencyReference{[]byte("large"), []byte("fixture"), []byte{1}, sp226Hash(large)}, large)
	})

	// The body, then the pointer.
	n.refused("a pointer whose body has not arrived", func() error { return n.gate.installCurrent(token, 1, hash1) })
	for label, run := range map[string]func() error{
		"a body of epoch zero":            func() error { _, e := n.gate.installBody(token, 0, body1); return e },
		"a body for no token":             func() error { _, e := n.gate.installBody(nil, 1, body1); return e },
		"a body for a token with a nonce": func() error { _, e := n.gate.installBody(append(bytes.Clone(token), 1), 1, body1); return e },
		"an empty body":                   func() error { _, e := n.gate.installBody(token, 1, nil); return e },
	} {
		n.refused(label, run)
	}
	installed, err := n.gate.installBody(token, 1, body1)
	require.NoError(t, err)
	require.Equal(t, hash1, installed)
	n.unchanged("the same body again", func() error { _, e := n.gate.installBody(token, 1, body1); return e })
	n.refused("equal epoch, another body", func() error { _, e := n.gate.installBody(token, 1, sp226Body(1, authority)); return e })
	n.refused("a check before the pointer", func() error { return n.gate.VerifyCurrent(token, 1, hash1, sp226Commitment(references)) })
	for label, run := range map[string]func() error{
		"a pointer of epoch zero":      func() error { return n.gate.installCurrent(token, 0, hash1) },
		"a pointer for no token":       func() error { return n.gate.installCurrent(nil, 1, hash1) },
		"a pointer with a short hash":  func() error { return n.gate.installCurrent(token, 1, hash1[:31]) },
		"a pointer with another hash":  func() error { return n.gate.installCurrent(token, 1, sp226Hash([]byte("another CEB"))) },
		"a pointer of an absent epoch": func() error { return n.gate.installCurrent(token, 2, hash1) },
	} {
		n.refused(label, run)
	}
	require.NoError(t, n.gate.installCurrent(token, 1, hash1))
	n.unchanged("the same pointer again", func() error { return n.gate.installCurrent(token, 1, hash1) })
	n.unchanged("the check", func() error { return n.gate.VerifyCurrent(token, 1, hash1, sp226Commitment(references)) })

	// Epochs 2, 3 and 5 arrive as bodies. The pointer takes 2, then 3; 5 is
	// a gap; 1 and 2 cannot come back; 3 cannot change.
	hashes := map[uint64][]byte{1: hash1}
	for _, epoch := range []uint64{5, 3, 2} {
		hashes[epoch], err = n.gate.installBody(token, epoch, sp226Body(epoch))
		require.NoError(t, err)
	}
	n.refused("a later epoch over a gap", func() error { return n.gate.installCurrent(token, 3, hashes[3]) })
	n.refused("a later epoch over a larger gap", func() error { return n.gate.installCurrent(token, 5, hashes[5]) })
	require.NoError(t, n.gate.installCurrent(token, 2, hashes[2]))
	n.refused("the earlier epoch again", func() error { return n.gate.installCurrent(token, 1, hash1) })
	n.refused("a check of the earlier epoch", func() error { return n.gate.VerifyCurrent(token, 1, hash1, sp226Commitment(references)) })
	n.refused("a check of a later epoch that is not current", func() error { return n.gate.VerifyCurrent(token, 3, hashes[3], sp226Commitment(references)) })
	require.NoError(t, n.gate.installCurrent(token, 3, hashes[3]))
	n.refused("two epochs back", func() error { return n.gate.installCurrent(token, 1, hash1) })
	n.refused("one epoch back", func() error { return n.gate.installCurrent(token, 2, hashes[2]) })
	n.refused("the gap to epoch 5", func() error { return n.gate.installCurrent(token, 5, hashes[5]) })
	n.unchanged("the current epoch again", func() error { return n.gate.installCurrent(token, 3, hashes[3]) })
	n.unchanged("the check of the current epoch", func() error { return n.gate.VerifyCurrent(token, 3, hashes[3], sp226Commitment(references)) })

	// Another token is its own line.
	otherToken := []byte("OTHER-abcdef")
	n.refused("another token has no current CEB", func() error { return n.gate.VerifyCurrent(otherToken, 3, hashes[3], sp226Commitment(references)) })
	_, err = n.gate.installBody(otherToken, 7, sp226Body(7))
	require.NoError(t, err)
	require.NoError(t, n.gate.installCurrent(otherToken, 7, sp226Hash(sp226Body(7))), "the first pointer of a token may be of any epoch")
	n.unchanged("the first token is not touched", func() error { return n.gate.VerifyCurrent(token, 3, hashes[3], sp226Commitment(references)) })

	// A stored pointer that is no pointer, or holds the last epoch, takes no
	// successor.
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame(otherToken)...)
	_, err = n.gate.installBody(otherToken, 8, sp226Body(8))
	require.NoError(t, err)
	qualRecordPut(t, n.store, pointerKey, []byte("not a pointer"))
	n.refused("a successor of a malformed pointer", func() error { return n.gate.installCurrent(otherToken, 8, sp226Hash(sp226Body(8))) })
	qualRecordPut(t, n.store, pointerKey, qualRecordFrame(bytes.Repeat([]byte{0xff}, 8), sp226Hash(sp226Body(8))))
	n.refused("a successor of the last epoch", func() error { return n.gate.installCurrent(otherToken, 8, sp226Hash(sp226Body(8))) })
}

// The check itself. It is satisfied only by the exact current CEB with its
// complete dependency set, all in the node's own state, committing to the
// exact dependency hash asked for. It writes nothing, also when it refuses.
// The same decision is taken by a gate rebuilt on the reopened store.
func TestQualSP226CheckIsExactAndLocal(t *testing.T) {
	n := sp226NodeNew(t)
	token := []byte(sp226Token)
	references := sp226References()
	hash := n.deliver(1)
	commitment := sp226Commitment(references)
	check := func() error { return n.gate.VerifyCurrent(token, 1, hash, commitment) }
	n.unchanged("the exact request", check)
	require.Equal(t, len(references), n.decoder.verified)

	for label, run := range map[string]func() error{
		"another dependency hash": func() error { return n.gate.VerifyCurrent(token, 1, hash, sp226Hash([]byte("another set"))) },
		"the hash of a subset":    func() error { return n.gate.VerifyCurrent(token, 1, hash, sp226Commitment(references[:1])) },
		"no dependency hash":      func() error { return n.gate.VerifyCurrent(token, 1, hash, nil) },
		"a short dependency hash": func() error { return n.gate.VerifyCurrent(token, 1, hash, commitment[:31]) },
		"another CEB hash":        func() error { return n.gate.VerifyCurrent(token, 1, sp226Hash([]byte("another CEB")), commitment) },
		"a short CEB hash":        func() error { return n.gate.VerifyCurrent(token, 1, hash[:31], commitment) },
		"another epoch":           func() error { return n.gate.VerifyCurrent(token, 2, hash, commitment) },
		"epoch zero":              func() error { return n.gate.VerifyCurrent(token, 0, hash, commitment) },
		"another token":           func() error { return n.gate.VerifyCurrent([]byte("OTHER-abcdef"), 1, hash, commitment) },
		"a token with a nonce":    func() error { return n.gate.VerifyCurrent(append(bytes.Clone(token), 1), 1, hash, commitment) },
		"no token":                func() error { return n.gate.VerifyCurrent(nil, 1, hash, commitment) },
	} {
		n.refused(label, run)
	}

	// The dependency hash does not depend on the order the list is given in.
	n.unchanged("the same set listed in the other order", func() error {
		return n.gate.VerifyCurrent(token, 1, hash, sp226Commitment([]LocalDependencyReference{references[1], references[0]}))
	})

	// What the decoder says.
	failure := errors.New("the decoder's own refusal")
	for label, set := range map[string]func(*sp226Decoder){
		"the CEB is not canonically applied":      func(d *sp226Decoder) { d.currentErr = failure },
		"a dependency is not canonically applied": func(d *sp226Decoder) { d.dependencyErr = failure },
		"the body is not decodable":               func(d *sp226Decoder) { d.dependenciesErr = failure },
	} {
		set(n.decoder)
		root := n.root()
		require.ErrorIs(t, check(), failure, label)
		require.Equal(t, root, n.root(), label)
		n.decoder.currentErr, n.decoder.dependencyErr, n.decoder.dependenciesErr = nil, nil, nil
	}
	n.decoder.subset = true
	n.refused("the decoder names a subset", check)
	n.decoder.subset = false

	// Each stored piece, absent or different.
	pieces := map[string][]byte{
		"the pointer":         append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...),
		"the body":            sp226BodyKey(sp226Token, 1),
		"the first material":  sp226MaterialKey(references[0]),
		"the second material": sp226MaterialKey(references[1]),
	}
	for label, key := range pieces {
		original := qualRegistryValue(t, n.store, string(key))
		require.NotEmpty(t, original, label)
		qualRecordPut(t, n.store, key, nil)
		root := n.root()
		require.Error(t, check(), label+" absent")
		require.Equal(t, root, n.root(), label+" absent")
		qualRecordPut(t, n.store, key, append([]byte{1}, original...))
		root = n.root()
		require.Error(t, check(), label+" different")
		require.Equal(t, root, n.root(), label+" different")
		qualRecordPut(t, n.store, key, original)
		n.unchanged(label+" restored", check)
	}

	// A body that names no dependency, one twice, or one that never arrived.
	for label, list := range map[string][]LocalDependencyReference{
		"a dependency named twice":        {references[0], references[0]},
		"a dependency that never arrived": {references[0], {[]byte("schema"), []byte("fixture"), []byte{1}, sp226Hash([]byte("schema"))}},
		"a dependency of another version": {references[0], {references[1].Kind, references[1].ID, []byte{2}, references[1].Hash}},
	} {
		other := sp226NodeNew(t)
		for _, r := range references {
			require.NoError(t, other.gate.installDependency(r, sp226Material(string(r.Kind))))
		}
		body := sp226Body(1, list...)
		bodyHash, err := other.gate.installBody(token, 1, body)
		require.NoError(t, err)
		require.NoError(t, other.gate.installCurrent(token, 1, bodyHash), "the pointer does not vouch for the dependencies")
		other.refused(label, func() error { return other.gate.VerifyCurrent(token, 1, bodyHash, sp226Commitment(list)) })
	}

	// A consumer that knows only the epoch (a protected admin leg) gets the
	// same answer, and the hashes the node holds.
	gotHash, gotCommitment, epochErr := n.gate.VerifyCurrentEpoch(token, 1)
	require.NoError(t, epochErr)
	require.Equal(t, hash, gotHash)
	require.Equal(t, commitment, gotCommitment)
	byEpoch := func(token []byte, epoch uint64) func() error {
		return func() error {
			h, c, e := n.gate.VerifyCurrentEpoch(token, epoch)
			require.Nil(t, h)
			require.Nil(t, c)
			return e
		}
	}
	n.refused("by epoch: another epoch", byEpoch(token, 2))
	n.refused("by epoch: epoch zero", byEpoch(token, 0))
	n.refused("by epoch: another token", byEpoch([]byte("OTHER-abcdef"), 1))
	n.refused("by epoch: a token with a nonce", byEpoch(append(bytes.Clone(token), 1), 1))
	n.refused("by epoch: no token", byEpoch(nil, 1))
	for label, key := range pieces {
		original := qualRegistryValue(t, n.store, string(key))
		qualRecordPut(t, n.store, key, append([]byte{1}, original...))
		root := n.root()
		require.Error(t, byEpoch(token, 1)(), "by epoch: "+label+" different")
		require.Equal(t, root, n.root())
		qualRecordPut(t, n.store, key, original)
	}
	n.decoder.dependencyErr = failure
	require.ErrorIs(t, byEpoch(token, 1)(), failure)
	n.decoder.dependencyErr = nil
	undecoded, undecodedErr := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, undecodedErr)
	_, _, epochErr = undecoded.VerifyCurrentEpoch(token, 1)
	require.ErrorIs(t, epochErr, errCurrentLocalDependency, "by epoch: no decoder")

	// Restart: the store is committed and reopened, the gate rebuilt.
	_, err := n.store.Commit()
	require.NoError(t, err)
	reopened := qualSP224Reopen(t, n.store)
	again, _ := sp226Gate(t, reopened)
	require.NoError(t, again.VerifyCurrent(token, 1, hash, commitment))
	require.ErrorIs(t, again.VerifyCurrent(token, 1, hash, sp226Hash([]byte("another set"))), errCurrentLocalDependency)
	require.ErrorIs(t, again.installCurrent(token, 1, sp226Hash([]byte("another CEB"))), errCurrentLocalDependency)
	require.NoError(t, again.installCurrent(token, 1, hash))
}

// Construction. A gate has no decoder until the row that produces CEBs
// installs one, once; without it every check is refused. The seal owners
// require a gate over their own store.
func TestQualSP226GateConstruction(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	args := ArgsLocalDependencyGate{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096}
	for label, change := range map[string]func(*ArgsLocalDependencyGate){
		"no store":           func(a *ArgsLocalDependencyGate) { a.Accounts = nil },
		"no marshaller":      func(a *ArgsLocalDependencyGate) { a.Marshaller = nil },
		"no hasher":          func(a *ArgsLocalDependencyGate) { a.Hasher = nil },
		"no record capacity": func(a *ArgsLocalDependencyGate) { a.RecordBytes = 0 },
	} {
		changed := args
		change(&changed)
		gate, err := NewLocalDependencyGate(changed)
		require.Error(t, err, label)
		require.Nil(t, gate, label)
	}
	gate, err := NewLocalDependencyGate(args)
	require.NoError(t, err)
	require.False(t, gate.IsInterfaceNil())
	require.True(t, (*LocalDependencyGate)(nil).IsInterfaceNil())

	// No decoder: the writer and reader both refuse. Independently deliver
	// valid fixture records through a gate with an admitted decoder so that
	// the reader's missing-decoder check still has complete local state.
	n := &sp226Node{t: t, store: store, gate: gate}
	token, body := []byte(sp226Token), sp226Body(1)
	requireReplicaRefusal(n, "a body without a decoder", func() error {
		hash, e := gate.installBody(token, 1, body)
		require.Nil(t, hash)
		return e
	})
	writer, _ := sp226Gate(t, store)
	delivery := &sp226Node{t: t, store: store, gate: writer}
	hash := delivery.deliver(1)
	requireReplicaRefusal(n, "a pointer without a decoder", func() error {
		return gate.installCurrent(token, 1, hash)
	})
	n.refused("a check without a decoder", func() error {
		return gate.VerifyCurrent([]byte(sp226Token), 1, hash, sp226Commitment(sp226References()))
	})
	require.ErrorIs(t, gate.SetDecoder(nil), errCurrentLocalDependency)
	var none *sp226Decoder
	require.ErrorIs(t, gate.SetDecoder(none), errCurrentLocalDependency)
	decoder := &sp226Decoder{}
	require.NoError(t, gate.SetDecoder(decoder))
	// One decoder per CEB format on a node (the interface's rule): a second
	// one is refused, the same one again is refused, and the first stays the
	// one that is asked.
	second := &sp226Decoder{dependenciesErr: errors.New("the second decoder was asked")}
	require.ErrorIs(t, gate.SetDecoder(second), errCurrentLocalDependency, "a second decoder beside the first")
	require.ErrorIs(t, gate.SetDecoder(decoder), errCurrentLocalDependency, "the same decoder again")
	asked := decoder.currents
	require.NoError(t, gate.VerifyCurrent([]byte(sp226Token), 1, hash, sp226Commitment(sp226References())))
	require.Equal(t, asked+1, decoder.currents, "the first decoder is the one asked")
	require.False(t, (&localDependencyDecoderHost{decoder: decoder}).IsInterfaceNil())

	// The same dependency written in two ways (a one-byte and a four-byte
	// version) has two hashes: why the references come from the one decoder.
	a := sp226References()[0]
	short, err := LocalDependencyCommitment(blake2b.NewBlake2b(), []LocalDependencyReference{{a.Kind, a.ID, []byte{1}, a.Hash}})
	require.NoError(t, err)
	long, err := LocalDependencyCommitment(blake2b.NewBlake2b(), []LocalDependencyReference{{a.Kind, a.ID, []byte{0, 0, 0, 1}, a.Hash}})
	require.NoError(t, err)
	require.NotEqual(t, short, long)

	// A gate too small for the reader's reference bound takes no decoder.
	tiny := args
	tiny.RecordBytes = 1
	small, err := NewLocalDependencyGate(tiny)
	require.NoError(t, err)
	require.Error(t, small.SetDecoder(&sp226Decoder{}))

	// The seal owners: no gate, or a gate over another store.
	elsewhere, _ := sp226Gate(t, qualRegistrationStore(t, 0))
	for label, dependencies := range map[string]*LocalDependencyGate{"no gate": nil, "a gate over another store": elsewhere} {
		seal, sealErr := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: blake2b.NewBlake2b(), Shard: 0, Shards: 3, RecordBytes: 4096, Dependencies: dependencies})
		require.ErrorIs(t, sealErr, ErrLifecycleSeal, label)
		require.Nil(t, seal, label)
	}
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Shard: 0, Shards: 3, RecordBytes: 4096, Dependencies: gate})
	require.NoError(t, err)
	require.Same(t, gate, seal.Dependencies())

	// The seal owner, and with it the node's gate, is found behind its
	// installed call and behind no other function.
	require.Same(t, seal, LifecycleSealOf(seal.Function()))
	require.Nil(t, LifecycleSealOf(nil))
	require.Nil(t, LifecycleSealOf((*lifecycleSealFunction)(nil)))
	shard := sp232ShardNew(t, 0)
	require.Nil(t, LifecycleSealOf(shard.function), "the admin leg destination is no seal call")
}

// A failed native read or write at any step of a delivery or of a check is an
// error of that request: nothing is half written and nothing is accepted.
// Every store operation of each request is failed once in turn.
func TestQualSP226NativeFailuresDenyDeliveryAndCheck(t *testing.T) {
	for _, peer := range []bool{false, true} {
		store := qualRegistrationStore(t, 0)
		faults := &sp232Faults{AccountsAdapter: store, peer: peer}
		gate, _ := sp226Gate(t, faults)
		token := []byte(sp226Token)
		references := sp226References()
		body := sp226Body(1)
		hash := sp226Hash(body)
		root := func() []byte {
			r, err := store.RootHash()
			require.NoError(t, err)
			return bytes.Clone(r)
		}
		var snapshot int
		revert := func() { require.NoError(t, store.RevertToSnapshot(snapshot)) }
		swept := 0
		step := func(run func() error) {
			snapshot = store.JournalLen()
			swept += sp232Sweep(t, faults, revert, root, run)
		}
		for _, r := range references {
			step(func() error { return gate.installDependency(r, sp226Material(string(r.Kind))) })
		}
		step(func() error { _, e := gate.installBody(token, 1, body); return e })
		step(func() error { return gate.installCurrent(token, 1, hash) })
		step(func() error { return gate.VerifyCurrent(token, 1, hash, sp226Commitment(references)) })
		step(func() error { _, _, e := gate.VerifyCurrentEpoch(token, 1); return e })
		// The repeats read and write nothing new, and fail the same way.
		step(func() error { return gate.installDependency(references[0], sp226Material("authority")) })
		step(func() error { return gate.installCurrent(token, 1, hash) })
		require.Positive(t, swept)
		require.NoError(t, gate.VerifyCurrent(token, 1, hash, sp226Commitment(references)))
	}

	// A reference whose identity does not fit a record has no key.
	n := sp226NodeNew(t)
	large := bytes.Repeat([]byte{1}, 4096)
	material := []byte("material")
	root := n.root()
	require.Error(t, n.gate.installDependency(LocalDependencyReference{[]byte("authority"), large, []byte{1}, sp226Hash(material)}, material),
		"an identifier over the record bound")
	require.Equal(t, root, n.root())

	// A node whose record bound holds a token but not a token with its epoch
	// can name no CEB body, so it takes neither a body nor a pointer.
	narrow, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 16})
	require.NoError(t, err)
	_, err = narrow.installBody([]byte(sp226Token), 1, []byte("body"))
	require.Error(t, err)
	require.Error(t, narrow.installCurrent([]byte(sp226Token), 1, sp226Hash([]byte("body"))))
	require.Equal(t, root, n.root())
}

// The dependency hash has one definition (owner decision entry 52, point
// 26-A). The vectors were computed outside the product (a script kept with
// the row's evidence); the product gives each of them, whatever order the
// references are given in, and gives no hash for a list that has none.
func TestQualSP226DependencyHashVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_26_dependency_hash_vectors.json")
	require.NoError(t, err)
	var file struct {
		Tag     string `json:"tag"`
		Vectors []struct {
			Name       string `json:"name"`
			References []struct {
				Kind, Identifier string
				Version          string `json:"version_hex"`
				Hash             string `json:"hash_hex"`
			} `json:"references"`
			Commitment string `json:"commitment_hex"`
		} `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, LocalDependencyCommitmentTag, file.Tag)
	require.Len(t, file.Vectors, 6)
	hasher := blake2b.NewBlake2b()
	seen := map[string]string{}
	for _, v := range file.Vectors {
		var references []LocalDependencyReference
		for _, r := range v.References {
			version, e := hex.DecodeString(r.Version)
			require.NoError(t, e)
			hash, e := hex.DecodeString(r.Hash)
			require.NoError(t, e)
			references = append(references, LocalDependencyReference{[]byte(r.Kind), []byte(r.Identifier), version, hash})
		}
		got, e := LocalDependencyCommitment(hasher, references)
		require.NoError(t, e, v.Name)
		require.Equal(t, v.Commitment, hex.EncodeToString(got), v.Name)
		require.Equal(t, sp226Commitment(references), got, v.Name+": the test's own computation")
		reversed := make([]LocalDependencyReference, len(references))
		for i, r := range references {
			reversed[len(references)-1-i] = r
		}
		again, e := LocalDependencyCommitment(hasher, reversed)
		require.NoError(t, e)
		require.Equal(t, got, again, v.Name+": order given does not matter")
		if earlier, repeated := seen[v.Commitment]; repeated {
			require.Contains(t, v.Name, "other order", "%s and %s have one hash", earlier, v.Name)
		}
		seen[v.Commitment] = v.Name
	}
	require.Len(t, seen, 5, "five different lists, five different hashes")

	a := sp226References()[0]
	for label, list := range map[string][]LocalDependencyReference{
		"no reference":                      nil,
		"a reference without a kind":        {{nil, a.ID, a.Version, a.Hash}},
		"a reference without an identifier": {{a.Kind, nil, a.Version, a.Hash}},
		"a reference without a version":     {{a.Kind, a.ID, nil, a.Hash}},
		"a hash of 31 bytes":                {{a.Kind, a.ID, a.Version, a.Hash[:31]}},
		"a hash of 33 bytes":                {{a.Kind, a.ID, a.Version, append(bytes.Clone(a.Hash), 0)}},
		"one reference twice":               {a, a},
		"one identity with two hashes":      {a, {a.Kind, a.ID, a.Version, sp226Hash([]byte("another"))}},
	} {
		hash, e := LocalDependencyCommitment(hasher, list)
		require.ErrorIs(t, e, errCurrentLocalDependency, label)
		require.Nil(t, hash, label)
	}
	_, err = LocalDependencyCommitment(nil, []LocalDependencyReference{a})
	require.ErrorIs(t, err, errCurrentLocalDependency)
	// Fields are framed, not concatenated: moving a byte between two fields
	// changes the hash.
	left, err := LocalDependencyCommitment(hasher, []LocalDependencyReference{{[]byte("ab"), []byte("c"), a.Version, a.Hash}})
	require.NoError(t, err)
	right, err := LocalDependencyCommitment(hasher, []LocalDependencyReference{{[]byte("a"), []byte("bc"), a.Version, a.Hash}})
	require.NoError(t, err)
	require.NotEqual(t, left, right)
}
