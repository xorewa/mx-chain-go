package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// Labelled independent source only. It cannot establish real authority,
// allocated fence keys, actual canonical ACKs or production root history.
type r57RootHistoryFixture struct {
	t                            *testing.T
	root, predecessor, executing []byte
	shard                        uint32
	lineages                     []RootLineage
	selected                     map[RootLineage]nativeRootSelection
	err                          error
}

func (s *r57RootHistoryFixture) IsInterfaceNil() bool { return s == nil }
func (s *r57RootHistoryFixture) assertContext(c nativeRootReadContext) {
	s.t.Helper()
	require.Equal(s.t, s.shard, c.shard)
	require.Equal(s.t, s.root, c.root)
	require.Equal(s.t, s.predecessor, c.predecessor)
	require.Equal(s.t, s.executing, c.executing)
}
func (s *r57RootHistoryFixture) selectVerifiedRootLineages(c nativeRootReadContext, token []byte, epoch uint64, hash []byte) ([]RootLineage, error) {
	s.assertContext(c)
	require.Equal(s.t, []byte("fixture-token"), token)
	require.Equal(s.t, uint64(1), epoch)
	require.Equal(s.t, r04TestDigest("fixture ceb"), hash)
	return s.lineages, s.err
}
func (s *r57RootHistoryFixture) selectVerifiedRoot(c nativeRootReadContext, l RootLineage) (nativeRootSelection, error) {
	s.assertContext(c)
	return s.selected[l], s.err
}

func r57NativeRootFixture(t *testing.T, phase RootFencePhase, localActive bool, lineage RootLineage, shard uint32) (*nativeRootFenceReader, *r57RootHistoryFixture, RootAuthorityVersion, func()) {
	return r57NativeRootFixtureWithIndex(t, phase, localActive, lineage, shard, true)
}
func r57NativeRootFixtureWithIndex(t *testing.T, phase RootFencePhase, localActive bool, lineage RootLineage, shard uint32, includeIndex bool) (*nativeRootFenceReader, *r57RootHistoryFixture, RootAuthorityVersion, func()) {
	t.Helper()
	n := newSP222Node(t, shard, true)
	m := r04TestMapping(t, 4096)
	old, _, next := r04TestDraft(t, m, lineage)
	oldFields, err := m.version(old)
	require.NoError(t, err)
	nextFields, err := m.version(next)
	require.NoError(t, err)
	// This is inert protected-looking fixture DATA before the ordinary
	// parent is committed, not an installed root-fence key or ceremony.
	key := []byte(core.ProtectedKeyPrefix + "r57-detached-root-fence-test-only")
	selection := nativeRootSelection{version: old, fenceKey: key, localActive: localActive}
	fields := oldFields
	fence, err := m.initial(oldFields.ref)
	require.NoError(t, err)
	if phase != 0 {
		p := qualF3RootProgress(lineage, phase)
		p.TransitionID = r04TestDigest("transition fixture")
		p.Old, p.Target = oldFields.ref.version, nextFields.ref.version
		p.Current = p.Old
		if phase >= RootFenceCurrentConvergence {
			p.Current = p.Target
			fields = nextFields
			selection.version = next
		}
		tr := r04TransitionFields{p.TransitionID, oldFields.ref, nextFields.ref}
		selection.progress, selection.transition = &p, &tr
		fence, err = m.fence(tr, localActive)
		require.NoError(t, err)
	}
	selection.versionKey, selection.identityKey, selection.currentKey = fields.versionKey, fields.identityKey, fields.currentKey
	qualRecordPut(t, n.store, fields.versionKey, fields.body)
	if includeIndex {
		qualRecordPut(t, n.store, fields.identityKey, fields.ref.version.Hash)
	}
	qualRecordPut(t, n.store, fields.currentKey, fields.currentValue)
	qualRecordPut(t, n.store, key, fence)
	root, err := n.store.Commit()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args := n.imp.args
	args.Accounts = n.store
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	prior := newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, prior)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	capturedPrior, captureErr := prior.capture(h, n.hash(h))
	require.NoError(t, captureErr)
	prior.active = capturedPrior
	require.NotNil(t, prior.active)
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	src := &r57RootHistoryFixture{t: t, root: root, predecessor: n.tipHash, executing: n.hash(h), shard: shard, lineages: []RootLineage{lineage}, selected: map[RootLineage]nativeRootSelection{lineage: selection}}
	r, err := newNativeRootFenceReader(prior, ctx, src)
	require.NoError(t, err)
	before, journal := qualSP224State(t, n.store)
	return r, src, fields.ref.version, func() {
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
		clock.End(ctx)
	}
}
func TestQualR57NativeRootFenceSelectedParent(t *testing.T) {
	for _, test := range []struct {
		phase                              RootFencePhase
		localActive, localClear, openClear bool
	}{
		{0, false, true, true},
		{RootFenceDisseminating, true, false, false},
		{RootFenceTargetReadiness, true, false, false},
		{RootFenceCurrentConvergence, true, false, false},
		{RootFenceClearConvergence, true, false, false},
		{RootFenceClearConvergence, false, true, false},
		{RootFenceTerminal, false, true, true},
	} {
		r, _, expected, done := r57NativeRootFixture(t, test.phase, test.localActive, RootDrwaAuthAdmin, 0)
		require.Equal(t, test.localClear, VerifyLocalRootFence(r, 0, RootDrwaAuthAdmin, expected) == nil)
		checker, err := NewRootOpenFenceCheck(r)
		require.NoError(t, err)
		require.Equal(t, test.openClear, checker.VerifyNoBlockingRootFence([]byte("fixture-token"), 1, r04TestDigest("fixture ceb")) == nil)
		done()
	}
}

func TestQualR57NativeRootFenceRefusals(t *testing.T) {
	r, s, _, done := r57NativeRootFixture(t, 0, false, RootDrwaAuthAdmin, 0)
	defer done()
	require.False(t, r.IsInterfaceNil())
	require.True(t, (*nativeRootFenceReader)(nil).IsInterfaceNil())
	_, err := newNativeRootFenceReader(nil, r.header, s)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = newNativeRootFenceReader(&holderPriorReader{}, r.header, s)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = newNativeRootFenceReader(r.prior, nil, s)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = newNativeRootFenceReader(r.prior, r.header, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = (*nativeRootFenceReader)(nil).ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedLocalRootEffectivity(1, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedLocalRootEffectivity(core.MetachainShardId, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedLocalRootEffectivity(0, 0)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedRootEffectivity(nil, 1, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 0, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	s.err = errors.New("labelled source unavailable")
	_, err = r.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, s.err)
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	s.err = nil
	s.lineages = nil
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	s.lineages = []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance, RootDrwaAuthAdmin}
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	s.lineages = []RootLineage{RootDrwaAuthAdmin, RootDrwaAuthAdmin}
	_, err = r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity)
	s.lineages = []RootLineage{}
	got, err := r.ReadVerifiedRootEffectivity([]byte("fixture-token"), 1, r04TestDigest("fixture ceb"))
	require.NoError(t, err)
	require.NotNil(t, got.Required)
	require.Empty(t, got.Required)
	s.lineages = []RootLineage{RootDrwaAuthAdmin}
	sel := s.selected[RootDrwaAuthAdmin]
	for _, change := range []func(*nativeRootSelection){
		func(x *nativeRootSelection) { x.fenceKey = nil },
		func(x *nativeRootSelection) { x.fenceKey = append(bytes.Clone(x.fenceKey), 1) },
		func(x *nativeRootSelection) { x.version.version = 0 },
		func(x *nativeRootSelection) { x.localActive = true },
		func(x *nativeRootSelection) { x.version.policyRef = r04TestDigest("other policy") },
	} {
		x := sel
		change(&x)
		s.selected[RootDrwaAuthAdmin] = x
		_, err = r.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
		require.ErrorIs(t, err, ErrRootEffectivity)
	}
	s.selected[RootDrwaAuthAdmin] = sel
	// Expired block scope never falls back to mutable live state.
	r.prior.active = nil
	_, err = r.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
}

func TestQualR57NativeRootAllLineagesAndLoci(t *testing.T) {
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		for shard := uint32(0); shard < 3; shard++ {
			r, _, expected, done := r57NativeRootFixture(t, RootFenceTerminal, false, lineage, shard)
			require.NoError(t, VerifyLocalRootFence(r, shard, lineage, expected))
			done()
		}
	}
}

// An independently labelled native fixture with a changed local datum is
// not a current proof of the old datum. No real root record/writer is used.
func TestQualR57NativeRootFenceLiveConcordance(t *testing.T) {
	r, s, expected, done := r57NativeRootFixture(t, 0, false, RootDrwaAuthAdmin, 0)
	defer done()
	store := r.prior.codec.state.accounts.(*qualNativeStore)
	qualRecordPut(t, store, []byte("r57-ordinary-neighbour-fixture"), []byte("changed"))
	before, journal := qualSP224State(t, store)
	require.NoError(t, VerifyLocalRootFence(r, 0, RootDrwaAuthAdmin, expected))
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.NoError(t, store.RevertToSnapshot(0))
	qualRecordPut(t, store, s.selected[RootDrwaAuthAdmin].fenceKey, []byte("unqualified local fixture datum"))
	before, journal = qualSP224State(t, store)
	require.ErrorIs(t, VerifyLocalRootFence(r, 0, RootDrwaAuthAdmin, expected), ErrRootEffectivity)
	after, afterJournal = qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.NoError(t, store.RevertToSnapshot(0))
}

func TestQualR57NativeRootIdentityIndexRequired(t *testing.T) {
	r, _, expected, done := r57NativeRootFixtureWithIndex(t, 0, false, RootDrwaAuthAdmin, 0, false)
	require.ErrorIs(t, VerifyLocalRootFence(r, 0, RootDrwaAuthAdmin, expected), ErrRootEffectivity)
	done()
	r, s, expected, done := r57NativeRootFixture(t, 0, false, RootDrwaAuthAdmin, 0)
	defer done()
	fields, err := r.mapping.version(s.selected[RootDrwaAuthAdmin].version)
	require.NoError(t, err)
	store := r.prior.codec.state.accounts.(*qualNativeStore)
	qualRecordPut(t, store, fields.identityKey, r04TestDigest("unrelated fixture version label"))
	before, journal := qualSP224State(t, store)
	require.ErrorIs(t, VerifyLocalRootFence(r, 0, RootDrwaAuthAdmin, expected), ErrRootEffectivity)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	require.NoError(t, store.RevertToSnapshot(0))
}
