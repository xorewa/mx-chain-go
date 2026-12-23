package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualR24S03OriginalSelectorRefusalsSYNTHETIC(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	prior := s.finality.holderPrior
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	actKey, act, _, err := s.admission.inputs().nativeCurrent.nativeActivationParent(request.Binding.Token)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	unchanged := func(t *testing.T) {
		t.Helper()
		got, j := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, j)
	}
	control := func(t *testing.T) {
		t.Helper()
		i, err := prior.selectD01OriginalState(history.states, current, actKey, act)
		require.NoError(t, err)
		require.Equal(t, 2, i)
		unchanged(t)
	}
	control(t)
	short := *current
	short.keys, short.materials = short.keys[:1], short.materials[:1]
	mismatch := *current
	mismatch.materials = mismatch.materials[:len(mismatch.materials)-1]
	for _, tc := range []struct {
		name       string
		reader     *holderPriorReader
		view       *currentLocalView
		key, value []byte
	}{
		{"missing reader", nil, current, actKey, act},
		{"missing current", prior, nil, actKey, act},
		{"incomplete composition", prior, &short, actKey, act},
		{"missing material", prior, &mismatch, actKey, act},
		{"missing activation key", prior, current, nil, act},
		{"missing activation", prior, current, actKey, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i, err := tc.reader.selectD01OriginalState(history.states, tc.view, tc.key, tc.value)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Equal(t, -1, i)
			unchanged(t)
			control(t)
		})
	}
	for _, tc := range []struct {
		name string
		edit func([]NativeD01SelectedState)
	}{
		{"wrong root width", func(x []NativeD01SelectedState) { x[0].Root = nil }},
		{"zero predecessor nonce", func(x []NativeD01SelectedState) { x[0].Nonce = 0 }},
		{"early genesis", func(x []NativeD01SelectedState) { x[1].Genesis = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := append([]NativeD01SelectedState(nil), history.states...)
			tc.edit(bad)
			i, err := prior.selectD01OriginalState(bad, current, actKey, act)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Equal(t, -1, i)
			unchanged(t)
			control(t)
		})
	}
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}
	s.finality.args.Source = native
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	localControl := func(t *testing.T) {
		t.Helper()
		out, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
		require.NoError(t, err)
		require.Equal(t, history.want, out)
		unchanged(t)
	}
	localControl(t)
	refuse := func(t *testing.T, req d01CurrentizationRequest, reader NativeD01SelectedStateSource) {
		t.Helper()
		out, err := s.readNativeOriginalCurrentization(w.ctx, req, reader)
		require.ErrorIs(t, err, errD01Enrollment)
		require.Empty(t, out)
		unchanged(t)
	}
	t.Run("activation read unavailable", func(t *testing.T) {
		adapter := w.store.AccountsAdapter
		cause := errors.New("synthetic native activation read unavailable")
		fault := &sp238FaultStore{AccountsAdapter: adapter, failure: cause}
		w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
		defer func() { w.store.AccountsAdapter = adapter }()
		localRefuse := func() {
			out, readErr := s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.ErrorIs(t, readErr, cause)
			require.ErrorIs(t, readErr, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
			require.NotErrorIs(t, readErr, errD01Enrollment)
			require.Empty(t, out)
			unchanged(t)
		}
		_, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
		require.NoError(t, err)
		reads := fault.reads
		fault.reads = 0
		fault.failRead = 1
		localRefuse()
		require.Equal(t, 1, fault.reads)
		fault.failRead = 0
		localControl(t)
		fault.reads = 0
		fault.failRead = reads + 1
		localRefuse()
		require.Equal(t, reads+1, fault.reads)
		w.store.AccountsAdapter = adapter
		localControl(t)
	})
	for _, tc := range []struct {
		name string
		edit func(*HolderAppliedPlaneBinding)
	}{
		{"inactive binding", func(b *HolderAppliedPlaneBinding) { b.ActivationState = "WindDownDeny" }},
		{"meta binding", func(b *HolderAppliedPlaneBinding) { b.Shard = core.MetachainShardId }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := request
			bad.Binding = request.Binding.clone()
			tc.edit(&bad.Binding)
			refuse(t, bad, native)
			localControl(t)
		})
	}
	t.Run("missing activation owner", func(t *testing.T) {
		activation := s.finality.args.Activation
		s.finality.args.Activation = nil
		defer func() { s.finality.args.Activation = activation }()
		refuse(t, request, native)
		s.finality.args.Activation = activation
		localControl(t)
	})
	for _, tc := range []struct {
		name string
		edit func(*qualR24S03SelectedStateFixture)
	}{
		{"history budget above bound", func(n *qualR24S03SelectedStateFixture) { n.budget = s.finality.args.RecipientEvidenceBytes + 1 }},
		{"history too short", func(n *qualR24S03SelectedStateFixture) { n.states = n.states[:1] }},
		{"history above count bound", func(n *qualR24S03SelectedStateFixture) {
			limit := s.finality.args.RecipientEvidenceBytes / (2 * w.gate.codec.hasher.Size())
			more := make([]NativeD01SelectedState, limit+1)
			copy(more, n.states)
			more[len(more)-1] = n.states[len(n.states)-1]
			n.states = more
		}},
		{"other parent", func(n *qualR24S03SelectedStateFixture) { n.states[0].Header = history.want.Origin }},
		{"other parent root", func(n *qualR24S03SelectedStateFixture) { n.states[0].Root = history.before }},
		{"missing terminal genesis", func(n *qualR24S03SelectedStateFixture) { n.states[len(n.states)-1].Genesis = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := *native
			bad.states = append([]NativeD01SelectedState(nil), native.states...)
			tc.edit(&bad)
			refuse(t, request, &bad)
			localControl(t)
		})
	}
	refuse(t, request, &qualR24S03UnavailableStates{native})
	localControl(t)
}

type qualR24S03UnavailableStates struct{ NativeD01SelectedStateSource }

func (*qualR24S03UnavailableStates) ReadNativeD01SelectedStates(*HeaderTimeContext, HolderAppliedPlaneBinding) ([]NativeD01SelectedState, int, error) {
	return nil, 0, ErrFinalityImport
}

func TestQualR24S03OriginalPhysicalNonmembershipSYNTHETIC(t *testing.T) {
	args := qualReaderArgs(true)
	store := &qualNativeStore{AccountsAdapter: qualGenesisAccountsFromArgs(t, args)}
	protected, err := newProtectedState(store)
	require.NoError(t, err)
	require.NoError(t, protected.provisionGenesis())
	gate := sp238Gate(t, store)
	ceb := sp238NewCEB(t, "TOKEN-abcdef", registrationGenesisEpoch, "preserve-and-close", nil)
	activation := qualRecordFrame(ceb.body.token, sp226Hash([]byte("synthetic intent")), []byte("Active"), sp226Hash([]byte("synthetic commitment")))
	sp238SActivationReplica(t, store, gate, ceb, activation)
	root, err := store.Commit()
	require.NoError(t, err)
	current, _, err := gate.verifiedCurrentEpoch(ceb.body.token, registrationGenesisEpoch)
	require.NoError(t, err)
	key := append([]byte(registrationActivationPrefix), ceb.body.token...)
	j := store.JournalLen()
	unchanged := func() {
		t.Helper()
		now, journal := qualSP224State(t, store)
		require.Equal(t, root, now)
		require.Equal(t, j, journal)
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag)
	prior := &holderPriorReader{codec: gate.codec, flags: flags, trieDepth: 5}
	match, err := prior.d01OriginalStateAt(root, current, key, activation)
	require.NoError(t, err)
	require.True(t, match)
	unchanged()
	// A reader without the current layout flag must not conclude absence
	// solely from an empty logical lookup of physically retained DATA.
	prior.flags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	match, err = prior.d01OriginalStateAt(root, current, key, activation)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.False(t, match)
	unchanged()
	prior.flags = flags
	match, err = prior.d01OriginalStateAt(root, current, key, activation)
	require.NoError(t, err)
	require.True(t, match)
	unchanged()
}

func TestQualR24S03OriginalCanonicalRefusalsSYNTHETIC(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	f := s.finality
	source, ok := f.args.Source.(*sp222Source)
	require.True(t, ok)
	f.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	states := history.states
	origin := 2
	budget := f.args.RecipientEvidenceBytes
	root, journal := qualSP224State(t, w.store)
	unchanged := func(t *testing.T) {
		t.Helper()
		got, j := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, j)
	}
	control := func(t *testing.T) {
		t.Helper()
		out, err := f.readD01CanonicalOriginal(states, origin, budget)
		require.NoError(t, err)
		require.Equal(t, history.want, out)
		unchanged(t)
	}
	refuse := func(t *testing.T, r *FinalityImport, observations []NativeD01SelectedState, position, remaining int) {
		t.Helper()
		out, err := r.readD01CanonicalOriginal(observations, position, remaining)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Empty(t, out)
		unchanged(t)
	}
	control(t)
	for _, tc := range []struct {
		name       string
		pos, limit int
	}{
		{"negative origin", -1, budget},
		{"native parent uncarried", 0, budget},
		{"genesis origin", len(states) - 1, budget},
		{"selected origin without a matching carried result", 1, budget},
		{"budget above bound", origin, budget + 1},
	} {
		t.Run(tc.name, func(t *testing.T) { refuse(t, f, states, tc.pos, tc.limit); control(t) })
	}
	t.Run("missing finality owner", func(t *testing.T) { refuse(t, nil, states, origin, budget); control(t) })
	t.Run("missing projection reader", func(t *testing.T) {
		original := f.reader
		f.reader = nil
		defer func() { f.reader = original }()
		refuse(t, f, states, origin, budget)
		f.reader = original
		control(t)
	})
	t.Run("missing projection activation", func(t *testing.T) {
		original := f.reader.activation
		f.reader.activation = nil
		defer func() { f.reader.activation = original }()
		refuse(t, f, states, origin, budget)
		f.reader.activation = original
		control(t)
	})
	t.Run("not a local shard", func(t *testing.T) {
		original := f.args.SelfShardID
		f.args.SelfShardID = core.MetachainShardId
		defer func() { f.args.SelfShardID = original }()
		refuse(t, f, states, origin, budget)
		f.args.SelfShardID = original
		control(t)
	})
	h, ok := source.headers[string(states[1].Header)].(*block.HeaderV3)
	require.True(t, ok)
	b, ok := source.headers[string(states[0].Header)].(*block.HeaderV3)
	require.True(t, ok)
	require.Len(t, b.GetMetaBlockHashes(), 3)
	// The observed headers are labelled synthetic component metadata.
	// Change one property at a time; the real bounded reader must not
	// report a canonical transition on inconsistent history.
	substitute := func(t *testing.T, pos int, header data.HeaderHandler) {
		t.Helper()
		id, err := core.CalculateHash(f.args.Marshaller, f.args.Hasher, header)
		require.NoError(t, err)
		require.NotEqual(t, states[pos].Header, id)
		source.headers[string(id)] = header
		defer delete(source.headers, string(id))
		bad := append([]NativeD01SelectedState(nil), states...)
		bad[pos].Header = id
		refuse(t, f, bad, origin, budget)
		control(t)
	}
	t.Run("header kind", func(t *testing.T) {
		substitute(t, 1, &block.Header{ShardID: h.GetShardID(), Nonce: h.GetNonce(), Epoch: h.GetEpoch(), Round: h.GetRound()})
	})
	t.Run("reference count", func(t *testing.T) {
		other := b.ShallowClone().(*block.HeaderV3)
		refs := make([][]byte, process.MaxMetaHeadersAllowedInOneShardBlock+1)
		for i := range refs {
			refs[i] = b.GetMetaBlockHashes()[i%3]
		}
		require.NoError(t, other.SetMetaBlockHashes(refs))
		substitute(t, 0, other)
	})
	t.Run("reference order", func(t *testing.T) {
		other := b.ShallowClone().(*block.HeaderV3)
		refs := append([][]byte(nil), b.GetMetaBlockHashes()...)
		refs[0], refs[1] = refs[1], refs[0]
		require.NoError(t, other.SetMetaBlockHashes(refs))
		substitute(t, 0, other)
	})
	t.Run("carrying outside selected history", func(t *testing.T) {
		other := h.ShallowClone().(*block.HeaderV3)
		require.NoError(t, other.SetRound(h.GetRound()+1))
		substitute(t, 1, other)
	})
	t.Run("native source coordinate mismatch", func(t *testing.T) {
		bad := append([]NativeD01SelectedState(nil), states...)
		bad[origin].Nonce++
		refuse(t, f, bad, origin, budget)
		control(t)
	})
	t.Run("consumer coordinate mismatch", func(t *testing.T) {
		bad := append([]NativeD01SelectedState(nil), states...)
		bad[1].Nonce++
		refuse(t, f, bad, origin, budget)
		control(t)
	})
	t.Run("consumer not V3", func(t *testing.T) {
		bad := append([]NativeD01SelectedState(nil), states...)
		bad[1].V3 = false
		refuse(t, f, bad, origin, budget)
		control(t)
	})
	t.Run("canonical projection refuses", func(t *testing.T) {
		verifier, ok := f.reader.proofs.(*canonicalTestProofVerifier)
		require.True(t, ok)
		verifier.failure = errors.New("synthetic proof verification unavailable")
		defer func() { verifier.failure = nil }()
		refuse(t, f, states, origin, budget)
		verifier.failure = nil
		control(t)
	})
	t.Run("shared charge boundaries", func(t *testing.T) {
		first, err := f.fetch(f.args.SelfShardID, states[1].Header)
		require.NoError(t, err)
		last, err := f.fetch(f.args.SelfShardID, states[0].Header)
		require.NoError(t, err)
		refs := b.GetMetaBlockHashes()
		chain, err := f.walk(refs[len(refs)-1], len(refs)+2)
		require.NoError(t, err)
		carried, err := f.fetchProofed(f.args.SelfShardID, history.want.Carrying)
		require.NoError(t, err)
		original, err := f.fetch(f.args.SelfShardID, history.want.Origin)
		require.NoError(t, err)
		all := [][]byte{first.raw, last.raw}
		for _, link := range chain {
			all = append(all, link.raw, link.proof)
		}
		all = append(all, carried.raw, carried.proof, original.raw)
		used := 0
		for _, raw := range all {
			require.NotEmpty(t, raw)
			used += len(raw)
			refuse(t, f, states, origin, used-1)
		}
		out, err := f.readD01CanonicalOriginal(states, origin, used)
		require.NoError(t, err)
		require.Equal(t, history.want, out)
		unchanged(t)
		control(t)
	})
}
