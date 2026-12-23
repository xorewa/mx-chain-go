package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This runs the original activation replica writer in the existing joined
// synthetic programme fixture, without a D01 class or authentic S04 source.
// The state selector is tested independently of the native history provider.
func TestQualR24S03InitialActivationOriginSYNTHETIC(t *testing.T) {
	r := sp238ReplicatedNew(t, true)
	for _, shard := range []uint32{0, 1} {
		t.Run(string(rune('0'+shard)), func(t *testing.T) {
			store := r.chain.shards[shard].store
			owner := r.owners[shard]
			before := qualSP224Root(t, store)
			_, args := sp238Arguments(t, sp232Transfers(r.initial)[shard])
			out, err := owner.Function().ProcessBuiltinFunction(nil, nil, r.call(shard, args...))
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, out.ReturnCode)
			after, err := store.Commit()
			require.NoError(t, err)
			require.NotEqual(t, before, after)
			current, deps, err := owner.args.Dependencies.verifiedCurrentEpoch(r.e.token, registrationGenesisEpoch)
			require.NoError(t, err)
			require.NotEmpty(t, deps)
			actKey := append([]byte(registrationActivationPrefix), r.e.token...)
			act, err := owner.read(actKey)
			require.NoError(t, err)
			require.NotEmpty(t, act)
			prior := &holderPriorReader{codec: owner.codec, flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), trieDepth: 5}
			hash := owner.codec.hasher.Compute
			// Labelled component history positions; factory tests independently
			// prove the production native header/index/result history supplier.
			states := []NativeD01SelectedState{
				{Header: hash("synthetic later consumer"), Root: after, Nonce: 2, Active: true, V3: true},
				{Header: hash("synthetic original activation"), Root: after, Nonce: 1, Active: true, V3: true},
				{Header: hash("synthetic pre-activation genesis"), Root: before, Nonce: 0, Genesis: true},
			}
			root, journal := qualSP224State(t, store)
			unchanged := func() {
				got, j := qualSP224State(t, store)
				require.Equal(t, root, got)
				require.Equal(t, journal, j)
			}
			control := func() {
				i, err := prior.selectD01OriginalState(states, current, actKey, act)
				require.NoError(t, err)
				require.Equal(t, 1, i)
				unchanged()
			}
			control()
			for _, tc := range []struct {
				name string
				edit func([]NativeD01SelectedState)
			}{
				{"no distinct original", func(x []NativeD01SelectedState) { x[1].Root = before }},
				{"already present in genesis", func(x []NativeD01SelectedState) { x[2].Root = after }},
				{"wrong later state", func(x []NativeD01SelectedState) { x[0].Root = before }},
				{"unavailable historical root", func(x []NativeD01SelectedState) { x[1].Root = hash("unheld") }},
				{"inactive original", func(x []NativeD01SelectedState) { x[1].Active = false }},
				{"non V3 original", func(x []NativeD01SelectedState) { x[1].V3 = false }},
				{"incomplete history", func(x []NativeD01SelectedState) { x[1].Nonce = 0 }},
				{"missing genesis", func(x []NativeD01SelectedState) { x[2].Genesis = false }},
				{"wrong identity width", func(x []NativeD01SelectedState) { x[1].Header = []byte{1} }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bad := append([]NativeD01SelectedState(nil), states...)
					tc.edit(bad)
					i, e := prior.selectD01OriginalState(bad, current, actKey, act)
					require.ErrorIs(t, e, errD01Enrollment)
					if tc.name == "unavailable historical root" {
						qualY04AssertD01LocalHistoryCause(t, e)
					}
					require.Equal(t, -1, i)
					unchanged()
					control()
				})
			}
			i, err := prior.selectD01OriginalState(states, current, actKey, []byte("different activation"))
			require.ErrorIs(t, err, errD01Enrollment)
			require.Equal(t, -1, i)
			unchanged()
			control()
			badCurrent := *current
			badCurrent.materials = append([][]byte(nil), current.materials...)
			badCurrent.materials[len(badCurrent.materials)-1] = []byte("other dependency")
			i, err = prior.selectD01OriginalState(states, &badCurrent, actKey, act)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Equal(t, -1, i)
			unchanged()
			control()
		})
	}
}

// The existing SP2-22 fixture drives an actual native pending/final import
// story with labelled synthetic proof metadata. The D01 read-only route
// must derive the same original S/H/M/B and exact native result root,
// and must not alter either the live journal or that existing class.
func TestQualR24S03CanonicalOriginalRouteSYNTHETIC(t *testing.T) {
	for _, shard := range []uint32{0, 1} {
		t.Run(string(rune('0'+shard)), func(t *testing.T) {
			n := newSP222Node(t, shard, true)
			n.imp.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
			n.imp.args.Activation = func(uint32, uint64) error { return nil }
			n.imp.reader.activation = n.imp.args.Activation
			s, h, m := sp222ShardStory(n)
			b0 := n.run(n.next(false, m))
			b1 := n.run(n.next(false, n.meta(nil, nil)))
			b := n.run(n.next(false, n.meta(nil, nil)))
			later := n.run(n.next(false))
			require.NotEmpty(t, n.final("class/a"))
			states := []NativeD01SelectedState{}
			for _, header := range []data.HeaderHandler{later, b, b1, b0, h, s} {
				id := n.hash(header)
				states = append(states, NativeD01SelectedState{Header: id, Root: n.executed[string(id)].root, Nonce: header.GetNonce(), Active: true, V3: true})
			}
			states = append(states, NativeD01SelectedState{Genesis: true})
			origin := len(states) - 2
			want := d01CanonicalOriginalTransition{Origin: n.hash(s), Root: n.executed[string(n.hash(s))].root, Carrying: n.hash(h), Meta: m, Consumer: n.hash(b)}
			root, journal := qualSP224State(t, n.store)
			unchanged := func() {
				got, j := qualSP224State(t, n.store)
				require.Equal(t, root, got)
				require.Equal(t, journal, j)
				require.NotEmpty(t, n.final("class/a"))
			}
			control := func(t *testing.T) {
				t.Helper()
				actual, e := n.imp.readD01CanonicalOriginal(states, origin, n.imp.args.RecipientEvidenceBytes)
				require.NoError(t, e)
				require.Equal(t, want, actual)
				unchanged()
			}
			control(t)
			for _, tc := range []struct {
				name string
				edit func([]NativeD01SelectedState)
			}{
				{"wrong original root", func(x []NativeD01SelectedState) { x[origin].Root = bytes.Clone(root); x[origin].Root[0] ^= 1 }},
				{"carrying outside selected path", func(x []NativeD01SelectedState) { x[origin-1].Header = n.hash(b0) }},
				{"other consumer identity", func(x []NativeD01SelectedState) { x[1].Header = n.hash(b0) }},
				{"inactive consumer", func(x []NativeD01SelectedState) { x[origin-1].Active = false }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bad := append([]NativeD01SelectedState(nil), states...)
					tc.edit(bad)
					actual, e := n.imp.readD01CanonicalOriginal(bad, origin, n.imp.args.RecipientEvidenceBytes)
					require.ErrorIs(t, e, ErrFinalityImport)
					require.Empty(t, actual)
					unchanged()
					control(t)
				})
			}
			// One proofed descendant is not the canonical transition.
			actual, e := n.imp.readD01CanonicalOriginal(states[2:], origin-2, n.imp.args.RecipientEvidenceBytes)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			control(t)
			raw := n.src.results[string(want.Origin)]
			delete(n.src.results, string(want.Origin))
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, n.imp.args.RecipientEvidenceBytes)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			n.src.results[string(want.Origin)] = raw
			control(t)
			mProof := n.src.proofs[string(want.Meta)]
			delete(n.src.proofs, string(want.Meta))
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, n.imp.args.RecipientEvidenceBytes)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			n.src.proofs[string(want.Meta)] = mProof
			control(t)
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, 0)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			control(t)

			p := n.src.proofs[string(want.Carrying)]
			delete(n.src.proofs, string(want.Carrying))
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, n.imp.args.RecipientEvidenceBytes)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			n.src.proofs[string(want.Carrying)] = p
			control(t)
			n.src.failure = errors.New("synthetic writer unavailable")
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, n.imp.args.RecipientEvidenceBytes)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			n.src.failure = nil
			control(t)
			actual, e = n.imp.readD01CanonicalOriginal(states, origin, 1)
			require.ErrorIs(t, e, ErrFinalityImport)
			require.Empty(t, actual)
			unchanged()
			control(t)
		})
	}
}

// Reuse the existing synthetic SP2-22 bound, not an admitted D01 tariff.
func qualEvidenceLimitsForS03Test() int { return 1 << 20 }

// The fixture's selected states refer to the actual account commits of the
// existing D01 local-data world. Its native protocol metadata is synthetic,
// and is not an authentic D01 transition, assessment or S04 observation.
type qualR24S03HistoryFixture struct {
	before, activation []byte
	states             []NativeD01SelectedState
	want               d01CanonicalOriginalTransition
}

func (f *qualR24S03HistoryFixture) build(t *testing.T, n *sp222Node, root []byte) {
	t.Helper()
	genesis := NativeD01SelectedState{Header: n.tipHash, Root: f.before, Nonce: n.tip.GetNonce(), Genesis: true}
	require.NotEqual(t, f.before, f.activation)
	s := n.next(false)
	n.tip, n.tipHash = s, n.hold(s)
	sHash := bytes.Clone(n.tipHash)
	n.uncarried = []sp222Executed{{header: s, hash: sHash, root: f.activation}}
	h := n.next(true)
	n.tip, n.tipHash = h, n.hold(h)
	hHash := bytes.Clone(n.tipHash)
	results := h.GetExecutionResultsHandlers()
	require.Len(t, results, 1)
	raw, err := n.mar.Marshal(results[0])
	require.NoError(t, err)
	n.src.results[string(sHash)] = raw
	n.src.resultEpoch[string(sHash)] = s.GetEpoch()
	m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	b := n.next(false, m, n.meta(nil, nil), n.meta(nil, nil))
	n.tip, n.tipHash = b, n.hold(b)
	f.states = []NativeD01SelectedState{
		{Header: n.tipHash, Root: root, Nonce: b.GetNonce(), Active: true, V3: true},
		{Header: hHash, Root: root, Nonce: h.GetNonce(), Active: true, V3: true},
		{Header: sHash, Root: f.activation, Nonce: s.GetNonce(), Active: true, V3: true},
		genesis,
	}
	f.want = d01CanonicalOriginalTransition{Origin: sHash, Root: f.activation, Carrying: hHash, Meta: m, Consumer: n.tipHash}
}

type qualR24S03SelectedStateFixture struct {
	*sp222Source
	states  []NativeD01SelectedState
	budget  int
	failure error
}

func (f *qualR24S03SelectedStateFixture) ReadNativeD01SelectedHistory(*HeaderTimeContext, HolderAppliedPlaneBinding, []byte) ([]byte, error) {
	return nil, ErrFinalityImport
}
func (f *qualR24S03SelectedStateFixture) ReadNativeD01SelectedStates(*HeaderTimeContext, HolderAppliedPlaneBinding) ([]NativeD01SelectedState, int, error) {
	if f.failure != nil {
		return nil, 0, f.failure
	}
	return f.states, f.budget, nil
}
func (f *qualR24S03SelectedStateFixture) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (f *qualR24S03SelectedStateFixture) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

type qualR24S03ReplicaRefusal struct {
	t          *testing.T
	request    d01CurrentizationRequest
	transition d01CanonicalOriginalTransition
	calls      int
}

func (r *qualR24S03ReplicaRefusal) IsInterfaceNil() bool { return r == nil }
func (r *qualR24S03ReplicaRefusal) VerifyD01CanonicalReplica(_ *HeaderTimeContext, request d01CurrentizationRequest, transition d01CanonicalOriginalTransition) error {
	r.calls++
	require.Equal(r.t, r.request, request)
	require.Equal(r.t, r.transition, transition)
	return errD01Enrollment
}

func TestQualR24S03CanonicalOriginalMandatoryReplicaSYNTHETIC(t *testing.T) {
	for _, shard := range []uint32{0, 1} {
		t.Run(string(rune('0'+shard)), func(t *testing.T) {
			history := &qualR24S03HistoryFixture{}
			s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", shard, false, false, history)
			source, ok := s.finality.args.Source.(*sp222Source)
			require.True(t, ok)
			native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}
			s.finality.args.Source = native
			s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
			root, journal := qualSP224State(t, w.store)
			unchanged := func() { a, j := qualSP224State(t, w.store); require.Equal(t, root, a); require.Equal(t, journal, j) }
			require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
			actual, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.NoError(t, err)
			require.Equal(t, history.want, actual)
			unchanged()
			for _, edit := range []func(*HolderAppliedPlaneBinding){
				func(b *HolderAppliedPlaneBinding) { b.CEBEpoch++ },
				func(b *HolderAppliedPlaneBinding) { b.CEBHash = []byte("other CEB") },
				func(b *HolderAppliedPlaneBinding) { b.DependencyHash = []byte("other dependency") },
			} {
				bad := request
				bad.Binding = request.Binding.clone()
				edit(&bad.Binding)
				actual, err := s.readNativeOriginalCurrentization(w.ctx, bad, native)
				require.ErrorIs(t, err, errD01Enrollment)
				require.Empty(t, actual)
				unchanged()
				actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
				require.NoError(t, err)
				require.Equal(t, history.want, actual)
				unchanged()
			}
			budget := native.budget
			native.budget = 0
			actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Empty(t, actual)
			unchanged()
			native.budget = budget
			native.states = append([]NativeD01SelectedState(nil), history.states...)
			native.states[len(native.states)-1].Root = history.activation
			actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Empty(t, actual)
			unchanged()
			native.states = history.states
			result := source.results[string(history.want.Origin)]
			delete(source.results, string(history.want.Origin))
			actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.ErrorIs(t, err, errD01Enrollment)
			require.Empty(t, actual)
			unchanged()
			source.results[string(history.want.Origin)] = result
			actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.NoError(t, err)
			require.Equal(t, history.want, actual)
			unchanged()

			// Actual S04 is absent. A successful detached verifier must
			// not substitute for the typed native replica/ACK supplier.
			s.canonical = w.current
			require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
			require.Zero(t, w.current.calls)
			unchanged()
			refusal := &qualR24S03ReplicaRefusal{t: t, request: request, transition: history.want}
			s.replicas = refusal
			require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
			require.Equal(t, 1, refusal.calls)
			require.Zero(t, w.current.calls)
			unchanged()
			native.states = nil
			require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
			require.Equal(t, 1, refusal.calls, "missing local history must refuse before S04")
			unchanged()
			native.states = history.states
			actual, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
			require.NoError(t, err)
			require.Equal(t, history.want, actual)
			unchanged()
		})
	}
}
