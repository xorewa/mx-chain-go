package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Package 26.2 (SP2-26, P11: Plan L570; Part A L6317-6322 item 11,
// L5446-5447). In-process qualification of the existing local dependency
// gate's currentness checks (VerifyCurrent, VerifyCurrentEpoch) and the local
// reader they run. The CEB bodies, references, materials and decoder are the
// SYNTHETIC SP2-26 fixtures (sp226*): no admitted CEB, canonical import or
// appointed authority, and nothing runs on any network.

var errPkg26Root = errors.New("pkg26: native root hash unavailable")

// pkg26RootStore fails the at-th native root-hash read of the store and no
// other; every other operation is the native store's.
type pkg26RootStore struct {
	state.AccountsAdapter
	at, calls int
}

func (s *pkg26RootStore) RootHash() ([]byte, error) {
	s.calls++
	if s.calls == s.at {
		return nil, errPkg26Root
	}
	return s.AccountsAdapter.RootHash()
}

// pkg26HookDecoder is the synthetic SP2-26 decoder with a hook run inside
// each of its callbacks, before its answer: the gate's check must see what
// the hook did to the node's state.
type pkg26HookDecoder struct {
	*sp226Decoder
	onCurrent, onDependencies func()
}

func (d *pkg26HookDecoder) VerifyCurrent(token, pointer, body []byte) error {
	if d.onCurrent != nil {
		d.onCurrent()
	}
	return d.sp226Decoder.VerifyCurrent(token, pointer, body)
}

func (d *pkg26HookDecoder) Dependencies(body []byte) ([]LocalDependencyReference, error) {
	if d.onDependencies != nil {
		d.onDependencies()
	}
	return d.sp226Decoder.Dependencies(body)
}

func pkg26GateOver(t *testing.T, accounts state.AccountsAdapter, recordBytes int, decoder LocalDependencyDecoder) *LocalDependencyGate {
	t.Helper()
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: recordBytes})
	require.NoError(t, err)
	require.NoError(t, gate.SetDecoder(decoder))
	return gate
}

// 26.2: the check reads the node's state as it is when it answers. A decoder
// callback that changes the current pointer, the body or a dependency's
// material during the check is seen, and the check refuses; one that saves
// the same bytes again (a journal entry, no change of bytes) is not a change.
// Both consumers' entries, by hash (VerifyCurrent) and by epoch
// (VerifyCurrentEpoch), behave the same.
func TestQualClaudePkg262ChangeDuringTheCheckIsSeen(t *testing.T) {
	token := []byte(sp226Token)
	references := sp226References()
	commitment := sp226Commitment(references)
	// The key a callback writes, and the bytes it writes there (nil: the
	// stored bytes with one byte more).
	pieces := map[string][2][]byte{
		"the pointer":       {append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...), nil},
		"the body":          {sp226BodyKey(sp226Token, 1), nil},
		"a dependency":      {sp226MaterialKey(references[1]), nil},
		"nothing, a resave": {sp226BodyKey(sp226Token, 1), sp226Body(1)},
	}
	for _, stage := range []string{"current", "dependencies"} {
		for label, piece := range pieces {
			for _, byEpoch := range []bool{false, true} {
				store := qualRegistrationStore(t, 0)
				decoder := &pkg26HookDecoder{sp226Decoder: &sp226Decoder{known: map[string][]LocalDependencyReference{}}}
				gate := pkg26GateOver(t, store, 4096, decoder)
				n := &sp226Node{t: t, store: store, gate: gate}
				hash := n.deliver(1)
				key, value := piece[0], piece[1]
				if value == nil {
					value = append([]byte{1}, qualRegistryValue(t, store, string(key))...)
				}
				fired := 0
				hook := func() {
					fired++
					qualRecordPut(t, store, key, value)
				}
				if stage == "current" {
					decoder.onCurrent = hook
				} else {
					decoder.onDependencies = hook
				}
				var err error
				if byEpoch {
					var h, c []byte
					h, c, err = gate.VerifyCurrentEpoch(token, 1)
					if err != nil {
						require.Nil(t, h)
						require.Nil(t, c)
					}
				} else {
					err = gate.VerifyCurrent(token, 1, hash, commitment)
				}
				require.Equal(t, 1, fired, "%s/%s", stage, label)
				if label == "nothing, a resave" {
					require.NoError(t, err, "%s/%s/byEpoch=%v", stage, label, byEpoch)
				} else {
					require.ErrorIs(t, err, errCurrentLocalDependency, "%s/%s/byEpoch=%v", stage, label, byEpoch)
				}
			}
		}
	}
}

// 26.2: a native root-hash read that fails at any step of a check is the
// refusal of that check, never a pass and never a write; once no read fails,
// the same check answers. Both entries are swept, each read failed in turn.
func TestQualClaudePkg262NativeRootFailureRefuses(t *testing.T) {
	token := []byte(sp226Token)
	commitment := sp226Commitment(sp226References())
	checks := map[string]func(*LocalDependencyGate, []byte) error{
		"by hash": func(g *LocalDependencyGate, hash []byte) error { return g.VerifyCurrent(token, 1, hash, commitment) },
		"by epoch": func(g *LocalDependencyGate, hash []byte) error {
			h, c, e := g.VerifyCurrentEpoch(token, 1)
			if e == nil {
				require.Equal(t, hash, h)
				require.Equal(t, commitment, c)
			} else {
				require.Nil(t, h)
				require.Nil(t, c)
			}
			return e
		},
	}
	for label, run := range checks {
		swept := 0
		for at := 1; ; at++ {
			native := qualRegistrationStore(t, 0)
			n := &sp226Node{t: t, store: native}
			n.gate, _ = sp226Gate(t, native)
			hash := n.deliver(1)
			faults := &pkg26RootStore{AccountsAdapter: native}
			gate, _ := sp226Gate(t, faults)
			root, journal := qualSP224State(t, native)
			faults.at = at
			err := run(gate, hash)
			after, afterJournal := qualSP224State(t, native)
			require.Equal(t, root, after, "%s at %d", label, at)
			require.Equal(t, journal, afterJournal, "%s at %d", label, at)
			if faults.calls < at {
				require.NoError(t, err, "%s: no read failed", label)
				break
			}
			require.ErrorIs(t, err, errPkg26Root, "%s at %d", label, at)
			swept++
		}
		// The first read of the check, and the re-checks after each callback
		// and after the commitment: more than one root read is guarded.
		require.Greater(t, swept, 1, label)
	}
}

// 26.2: a node whose record bound holds a token but not the token's framed
// identity can name no current CEB of it: both entries refuse, and write
// nothing. The bound is the node's admitted record limit; nothing is widened.
func TestQualClaudePkg262TokenFrameOverTheRecordBound(t *testing.T) {
	token := []byte("ABCDEFGHIJ-abcdef")
	store := qualRegistrationStore(t, 0)
	gate := pkg26GateOver(t, store, len(token), &sp226Decoder{known: map[string][]LocalDependencyReference{}})
	root, journal := qualSP224State(t, store)
	h, c, err := gate.VerifyCurrentEpoch(token, 1)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	require.Nil(t, h)
	require.Nil(t, c)
	require.ErrorIs(t, gate.VerifyCurrent(token, 1, sp226Hash([]byte("body")), sp226Commitment(sp226References())), errInvalidRegistrationRecord)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)

	// A token longer than the bound itself is refused before any read.
	shorter := pkg26GateOver(t, store, len(token)-1, &sp226Decoder{known: map[string][]LocalDependencyReference{}})
	_, _, err = shorter.VerifyCurrentEpoch(token, 1)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.ErrorIs(t, shorter.VerifyCurrent(token, 1, sp226Hash([]byte("body")), sp226Commitment(sp226References())), errCurrentLocalDependency)
}

// 26.2: the commitment comparison takes only a view this reader resolved,
// with its complete hash-checked reference list. A view of another reader, a
// view without references, a view whose references have no commitment, no
// view and an expected hash of another width are refused; the same view with
// its own commitment is accepted.
func TestQualClaudePkg262CommitmentCheckTakesOnlyAResolvedView(t *testing.T) {
	token := []byte(sp226Token)
	n := sp226NodeNew(t)
	hash := n.deliver(1)
	commitment := sp226Commitment(sp226References())
	reader := n.gate.current
	view, err := reader.resolve(token, 1, hash)
	require.NoError(t, err)
	require.NoError(t, reader.verifyDependencyCommitment(view, commitment))

	other := sp226NodeNew(t)
	otherHash := other.deliver(1)
	foreign, err := other.gate.current.resolve(token, 1, otherHash)
	require.NoError(t, err)
	empty := *view
	empty.references = nil
	broken := *view
	broken.references = []currentLocalReference{{nil, []byte("fixture"), []byte{1}, sp226Hash([]byte("x"))}}
	for label, run := range map[string]func() error{
		"a view of another reader":            func() error { return reader.verifyDependencyCommitment(foreign, commitment) },
		"a view without references":           func() error { return reader.verifyDependencyCommitment(&empty, commitment) },
		"references that have no commitment":  func() error { return reader.verifyDependencyCommitment(&broken, commitment) },
		"no view":                             func() error { return reader.verifyDependencyCommitment(nil, commitment) },
		"an expected hash of 31 bytes":        func() error { return reader.verifyDependencyCommitment(view, commitment[:31]) },
		"no expected hash":                    func() error { return reader.verifyDependencyCommitment(view, nil) },
		"the commitment of another reference": func() error { return reader.verifyDependencyCommitment(view, sp226Hash(commitment)) },
	} {
		n.refused(label, run)
	}
}

// pkg26ObservedStore also counts stamp reads and account-read attempts,
// including failed loads which the shared fault wrapper does not count.
type pkg26ObservedStore struct {
	*sp232Faults
	rootReads, journalReads, accountReads int
}

func (s *pkg26ObservedStore) RootHash() ([]byte, error) {
	s.rootReads++
	return s.sp232Faults.RootHash()
}

func (s *pkg26ObservedStore) JournalLen() int {
	s.journalReads++
	return s.sp232Faults.JournalLen()
}

func (s *pkg26ObservedStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.accountReads++
	return s.sp232Faults.GetExistingAccount(address)
}

func (s *pkg26ObservedStore) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	s.accountReads++
	return s.sp232Faults.LoadAccount(address)
}

func (s *pkg26ObservedStore) assertUnread(t *testing.T, label string) {
	t.Helper()
	require.Zero(t, s.calls, label+": account operations")
	require.Zero(t, s.accountReads, label+": account read attempts")
	require.Zero(t, s.rootReads, label+": root observations")
	require.Zero(t, s.journalReads, label+": journal observations")
}

// 26.2: a request that names no valid token, or comes to a node without a
// decoder, is refused before the node's state is touched: no account is
// loaded and no record is read, by hash or by epoch. Every store access of
// the node fails here, so a read would surface as the store's error.
func TestQualClaudePkg262RefusedBeforeAnyRead(t *testing.T) {
	commitment := sp226Commitment(sp226References())
	hash := sp226Hash(sp226Body(1))
	for label, token := range map[string][]byte{
		"no token":             nil,
		"a token with a nonce": append([]byte(sp226Token), 1),
		"a lower-case ticker":  []byte("token-abcdef"),
		"no random suffix":     []byte("TOKEN"),
	} {
		faults := &pkg26ObservedStore{sp232Faults: &sp232Faults{AccountsAdapter: qualRegistrationStore(t, 0), at: 1}}
		gate, _ := sp226Gate(t, faults)
		h, c, err := gate.VerifyCurrentEpoch(token, 1)
		require.ErrorIs(t, err, errCurrentLocalDependency, "by epoch: "+label)
		require.Nil(t, h, label)
		require.Nil(t, c, label)
		faults.assertUnread(t, "by epoch: "+label)
		require.ErrorIs(t, gate.VerifyCurrent(token, 1, hash, commitment), errCurrentLocalDependency, "by hash: "+label)
		faults.assertUnread(t, "by hash: "+label)
	}
	faults := &pkg26ObservedStore{sp232Faults: &sp232Faults{AccountsAdapter: qualRegistrationStore(t, 0), at: 1}}
	undecoded, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: faults, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	_, _, err = undecoded.VerifyCurrentEpoch([]byte(sp226Token), 1)
	require.ErrorIs(t, err, errCurrentLocalDependency, "by epoch: no decoder")
	faults.assertUnread(t, "by epoch: no decoder")
	require.ErrorIs(t, undecoded.VerifyCurrent([]byte(sp226Token), 1, hash, commitment), errCurrentLocalDependency, "by hash: no decoder")
	faults.assertUnread(t, "by hash: no decoder")
}

// Positive control for the observation double, through the actual reader:
// an ordinary native stamp read reaches both counters, without an account load.
func TestQualClaudePkg262ReadObserverSeesNativeStamp(t *testing.T) {
	faults := &pkg26ObservedStore{sp232Faults: &sp232Faults{AccountsAdapter: qualRegistrationStore(t, 0), at: 1}}
	gate, _ := sp226Gate(t, faults)
	faults.assertUnread(t, "before native stamp")
	_, err := gate.current.stamp()
	require.NoError(t, err)
	require.Equal(t, 1, faults.rootReads)
	require.Equal(t, 1, faults.journalReads)
	require.Zero(t, faults.accountReads)
	require.Zero(t, faults.calls)
}
