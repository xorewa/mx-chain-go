package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Guard-mutation kill tests for C7/C8 (SP2-52/SP2-56). Every value here is a
// labelled test fixture: no lineage ID, fence key, ACK, appointment or root
// history is an allocated or installed value.

// claudeC7C8Source asserts nothing itself. It counts how often the reader
// consults it, so a refusal can be checked to happen before the source.
type claudeC7C8Source struct {
	lineages    []RootLineage
	lineagesErr error
	selected    map[RootLineage]nativeRootSelection
	err         error
	rootCalls   int
	rosterCalls int
	onRoot      func()
	onRoster    func()
}

func (s *claudeC7C8Source) IsInterfaceNil() bool { return s == nil }

func (s *claudeC7C8Source) selectVerifiedRootLineages(nativeRootReadContext, []byte, uint64, []byte) ([]RootLineage, error) {
	s.rosterCalls++
	if s.onRoster != nil {
		s.onRoster()
	}
	return s.lineages, s.lineagesErr
}

func (s *claudeC7C8Source) selectVerifiedRoot(_ nativeRootReadContext, l RootLineage) (nativeRootSelection, error) {
	s.rootCalls++
	if s.onRoot != nil {
		s.onRoot()
	}
	return s.selected[l], s.err
}

type claudeC7C8Lineage struct {
	selection       nativeRootSelection
	fields          r04VersionFields
	old, next       r04VersionFields
	oldDraft, draft r04VersionDraft
	fence           []byte
}

func claudeC7C8Key(name string) []byte {
	return []byte(core.ProtectedKeyPrefix + "claude-c7c8-test-only-" + name)
}

func claudeC7C8Records(t *testing.T, m *r04FieldMapping, lineage RootLineage, phase RootFencePhase, localActive bool, key []byte) claudeC7C8Lineage {
	t.Helper()
	oldDraft, _, nextDraft := r04TestDraft(t, m, lineage)
	oldFields, err := m.version(oldDraft)
	require.NoError(t, err)
	nextFields, err := m.version(nextDraft)
	require.NoError(t, err)
	out := claudeC7C8Lineage{old: oldFields, next: nextFields, fields: oldFields, oldDraft: oldDraft, draft: nextDraft}
	out.selection = nativeRootSelection{version: oldDraft, fenceKey: key, localActive: localActive}
	out.fence, err = m.initial(oldFields.ref)
	require.NoError(t, err)
	if phase != 0 {
		p := qualF3RootProgress(lineage, phase)
		p.TransitionID = r04TestDigest("claude c7c8 transition fixture")
		p.Old, p.Target = oldFields.ref.version, nextFields.ref.version
		p.Current = p.Old
		if phase >= RootFenceCurrentConvergence {
			p.Current = p.Target
			out.fields = nextFields
			out.selection.version = nextDraft
		}
		tr := r04TransitionFields{p.TransitionID, oldFields.ref, nextFields.ref}
		out.selection.progress, out.selection.transition = &p, &tr
		out.fence, err = m.fence(tr, localActive)
		require.NoError(t, err)
	}
	out.selection.versionKey, out.selection.identityKey, out.selection.currentKey = out.fields.versionKey, out.fields.identityKey, out.fields.currentKey
	return out
}

func claudeC7C8Puts(fields r04VersionFields, key, fence []byte) [][2][]byte {
	return [][2][]byte{{fields.versionKey, fields.body}, {fields.identityKey, fields.ref.version.Hash},
		{fields.currentKey, fields.currentValue}, {key, fence}}
}

func (l claudeC7C8Lineage) puts() [][2][]byte {
	return claudeC7C8Puts(l.fields, l.selection.fenceKey, l.fence)
}

type claudeC7C8Fixture struct {
	r     *nativeRootFenceReader
	src   *claudeC7C8Source
	store *qualNativeStore
	root  []byte
	// rootBefore is the committed root before the fixture records.
	rootBefore []byte
	tip        data.HeaderHandler
	// setParent replaces the native chain's last executed parent and result;
	// setResultRoot replaces only the result root of the fixture parent.
	setParent     func(data.HeaderHandler, []byte, []byte)
	setResultRoot func([]byte)
	done          func()
}

func claudeC7C8Build(t *testing.T, shard uint32, puts [][2][]byte, src *claudeC7C8Source) *claudeC7C8Fixture {
	t.Helper()
	n := newSP222Node(t, shard, true)
	// An earlier committed state with a populated system account data trie,
	// used only as another natively readable execution root.
	qualRecordPut(t, n.store, []byte("claude-c7c8-earlier-state-marker"), []byte("labelled marker"))
	rootBefore, err := n.store.Commit()
	require.NoError(t, err)
	for _, p := range puts {
		qualRecordPut(t, n.store, p[0], p[1])
	}
	root, err := n.store.Commit()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	var tip data.HeaderHandler = n.tip
	tipHash := n.tipHash
	var chain data.ChainHandler
	if shard == core.MetachainShardId {
		tip, tipHash = n.metaTip, n.metaHsh
		chain, err = blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	} else {
		chain, err = blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	}
	require.NoError(t, err)
	setParent := func(parent data.HeaderHandler, parentHash, resultRoot []byte) {
		base := &block.BaseExecutionResult{HeaderHash: parentHash, HeaderNonce: parent.GetNonce(), HeaderRound: parent.GetRound(),
			HeaderEpoch: parent.GetEpoch(), RootHash: resultRoot}
		if shard == core.MetachainShardId {
			chain.SetLastExecutionInfo(parent, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}})
			return
		}
		chain.SetLastExecutionInfo(parent, &block.ExecutionResult{BaseExecutionResult: base})
	}
	setResultRoot := func(resultRoot []byte) { setParent(tip, tipHash, resultRoot) }
	setResultRoot(root)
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
	r, err := newNativeRootFenceReader(prior, ctx, src)
	require.NoError(t, err)
	return &claudeC7C8Fixture{r: r, src: src, store: n.store, root: root, rootBefore: rootBefore, tip: tip,
		setParent: setParent, setResultRoot: setResultRoot, done: func() { clock.End(ctx) }}
}

func claudeC7C8Single(t *testing.T, l claudeC7C8Lineage, lineage RootLineage) *claudeC7C8Fixture {
	t.Helper()
	src := &claudeC7C8Source{lineages: []RootLineage{lineage}, selected: map[RootLineage]nativeRootSelection{lineage: l.selection}}
	return claudeC7C8Build(t, 0, l.puts(), src)
}

var (
	claudeC7C8Token = []byte("fixture-token")
	claudeC7C8CEB   = r04TestDigest("fixture ceb")
)

func claudeC7C8Local(f *claudeC7C8Fixture, lineage RootLineage) (RootLocalEffectivityRead, error) {
	return f.r.ReadVerifiedLocalRootEffectivity(0, lineage)
}

func claudeC7C8Open(f *claudeC7C8Fixture) (RootEffectivitySnapshot, error) {
	return f.r.ReadVerifiedRootEffectivity(claudeC7C8Token, 1, claudeC7C8CEB)
}

// A reader built around the constructor must still refuse a missing or
// typed-nil history source rather than dereference it.
func TestQualClaudeC7C8ReaderWithoutSourceRefuses(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("nil-source"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	withSource := func(source nativeRootHistorySource) *nativeRootFenceReader {
		return &nativeRootFenceReader{prior: f.r.prior, header: f.r.header, mapping: f.r.mapping, source: source}
	}
	accepts := func(name string) {
		t.Helper()
		good := withSource(f.src)
		_, err := good.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
		require.NoError(t, err, name)
		_, err = good.ReadVerifiedRootEffectivity(claudeC7C8Token, 1, claudeC7C8CEB)
		require.NoError(t, err, name)
	}
	// Control: the same literal construction with the fixture source reads
	// on both consumer paths; only the source differs below.
	accepts("control")
	var typedNil *claudeC7C8Source
	for _, source := range []nativeRootHistorySource{nil, typedNil} {
		bad := withSource(source)
		_, err := bad.ReadVerifiedLocalRootEffectivity(0, RootDrwaAuthAdmin)
		require.ErrorIs(t, err, ErrRootEffectivity)
		_, err = bad.ReadVerifiedRootEffectivity(claudeC7C8Token, 1, claudeC7C8CEB)
		require.ErrorIs(t, err, ErrRootEffectivity)
		accepts("restored")
	}
}

// An unknown lineage is refused before the history source is consulted, so a
// source error can never stand in for the reader's own refusal.
func TestQualClaudeC7C8InvalidLineageNeverReachesSource(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("invalid-lineage"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	// Control: a valid lineage reaches the source once and is accepted.
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	require.Equal(t, 1, f.src.rootCalls)
	unavailable := errors.New("labelled source unavailable")
	f.src.err = unavailable
	// With a valid lineage the source error is what the reader returns.
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, 2, f.src.rootCalls)
	for _, lineage := range []RootLineage{0, RootNetworkGovernance + 1, 255} {
		_, err = claudeC7C8Local(f, lineage)
		require.ErrorIs(t, err, ErrRootEffectivity)
		require.NotErrorIs(t, err, unavailable)
	}
	require.Equal(t, 2, f.src.rootCalls, "no source call for an invalid lineage")
	f.src.err = nil
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err, "restored")
}

// A source that writes during its selection is a read-only violation and is
// reported as the reader's own refusal identity on both consumer paths.
func TestQualClaudeC7C8SourceWriteRefused(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("source-write"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	calls, writes := 0, false
	callback := func() {
		calls++
		if writes {
			qualRecordPut(t, f.store, []byte("claude-c7c8-source-write"), []byte("labelled write"))
		}
	}
	for _, path := range []struct {
		name string
		hook *func()
		read func() error
	}{
		{"local", &f.src.onRoot, func() error { _, err := claudeC7C8Local(f, RootDrwaAuthAdmin); return err }},
		{"open", &f.src.onRoster, func() error { _, err := claudeC7C8Open(f); return err }},
	} {
		*path.hook = callback
		// Control: the same callback without a write is accepted.
		writes, calls = false, 0
		require.NoError(t, path.read(), path.name+" control")
		require.Equal(t, 1, calls, path.name+" control callback ran")
		writes = true
		require.ErrorIs(t, path.read(), ErrRootEffectivity, path.name)
		require.Equal(t, 2, calls, path.name+" writing callback ran")
		require.NoError(t, f.store.RevertToSnapshot(0))
		writes = false
		require.NoError(t, path.read(), path.name+" restored")
		*path.hook = nil
	}
}

// The selected version must belong to the requested lineage even when its
// records and fence are present and well formed.
func TestQualClaudeC7C8SelectionBoundToLineage(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("lineage-bound"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	f.src.selected[RootRecoveryAuthority] = l.selection
	_, err = claudeC7C8Local(f, RootRecoveryAuthority)
	require.ErrorIs(t, err, ErrRootEffectivity)
}

// The source-supplied fence coordinate must be a protected key within the
// codec bound (len <= maxBytes), even when a matching datum is stored there.
func TestQualClaudeC7C8FenceKeyBounds(t *testing.T) {
	m := r04TestMapping(t, 4096)
	probe := claudeC7C8Single(t, claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("probe")), RootDrwaAuthAdmin)
	max := probe.r.mapping.codec.maxBytes
	probe.done()
	sized := func(n int) []byte {
		k := []byte(core.ProtectedKeyPrefix + "claude-c7c8-sized-")
		return append(k, bytes.Repeat([]byte{'k'}, n-len(k))...)
	}
	for _, test := range []struct {
		name  string
		key   []byte
		clear bool
	}{
		{"unprotected key", []byte("claude-c7c8-test-only-unprotected-fence"), false},
		{"key above the codec bound", sized(max + 1), false},
		{"key at the codec bound", sized(max), true},
	} {
		l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, test.key)
		f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
		_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
		if test.clear {
			require.NoError(t, err, test.name)
		} else {
			require.ErrorIs(t, err, ErrRootEffectivity, test.name)
		}
		f.done()
	}
}

// With no progress record the selection is the explicit initial record; a
// transition or local-active flag without its progress is not accepted.
func TestQualClaudeC7C8AbsentProgressAdmitsNoTransition(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("no-progress"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	tr := r04TransitionFields{r04TestDigest("claude c7c8 transition fixture"), l.old.ref, l.next.ref}
	for name, change := range map[string]func(*nativeRootSelection){
		"transition without progress":   func(s *nativeRootSelection) { s.transition = &tr },
		"local-active without progress": func(s *nativeRootSelection) { s.localActive = true },
	} {
		sel := l.selection
		change(&sel)
		f.src.selected[RootDrwaAuthAdmin] = sel
		_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
		require.ErrorIs(t, err, ErrRootEffectivity, name)
		f.src.selected[RootDrwaAuthAdmin] = l.selection
		_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
		require.NoError(t, err, name+" restored")
	}
}

// Every field of the progress record must agree with the transition and the
// selected current version. Each case leaves the stored records and fence
// datum consistent with the transition, so only the coherence check refuses.
func TestQualClaudeC7C8TransitionCoherence(t *testing.T) {
	m := r04TestMapping(t, 4096)
	lineage := RootDrwaAuthAdmin
	refuse := func(f *claudeC7C8Fixture, name string, sel nativeRootSelection) {
		t.Helper()
		f.src.selected[lineage] = sel
		_, err := claudeC7C8Local(f, lineage)
		require.ErrorIs(t, err, ErrRootEffectivity, name)
	}
	withProgress := func(sel nativeRootSelection, change func(*RootTransitionProgress)) nativeRootSelection {
		p := *sel.progress
		change(&p)
		sel.progress = &p
		return sel
	}

	terminal := claudeC7C8Records(t, m, lineage, RootFenceTerminal, false, claudeC7C8Key("terminal"))
	f := claudeC7C8Single(t, terminal, lineage)
	got, err := claudeC7C8Local(f, lineage)
	require.NoError(t, err)
	require.Equal(t, RootFenceTransition, got.Read.Kind)
	noTransition := terminal.selection
	noTransition.transition = nil
	refuse(f, "progress without transition", noTransition)
	refuse(f, "invalid progress", withProgress(terminal.selection, func(p *RootTransitionProgress) { p.ClearACK = []uint32{0} }))
	refuse(f, "progress of another lineage", withProgress(terminal.selection, func(p *RootTransitionProgress) { p.Lineage = RootRecoveryAuthority }))
	refuse(f, "another transition ID", withProgress(terminal.selection, func(p *RootTransitionProgress) {
		p.TransitionID = r04TestDigest("claude c7c8 other transition")
	}))
	refuse(f, "another old version", withProgress(terminal.selection, func(p *RootTransitionProgress) {
		p.Old = RootAuthorityVersion{p.Old.Version, r04TestDigest("claude c7c8 other old")}
	}))
	f.done()

	// The target is checked while the old version is still current.
	early := claudeC7C8Records(t, m, lineage, RootFenceDisseminating, true, claudeC7C8Key("disseminating"))
	f = claudeC7C8Single(t, early, lineage)
	_, err = claudeC7C8Local(f, lineage)
	require.NoError(t, err)
	refuse(f, "another target version", withProgress(early.selection, func(p *RootTransitionProgress) {
		p.Target = RootAuthorityVersion{p.Target.Version, r04TestDigest("claude c7c8 other target")}
	}))
	f.done()

	// The successor's records are stored and selected while the progress
	// still names the old version as current.
	premature := early.selection
	premature.version = early.draft
	src := &claudeC7C8Source{lineages: []RootLineage{lineage}, selected: map[RootLineage]nativeRootSelection{lineage: premature}}
	f = claudeC7C8Build(t, 0, claudeC7C8Puts(early.next, premature.fenceKey, early.fence), src)
	_, err = claudeC7C8Local(f, lineage)
	require.ErrorIs(t, err, ErrRootEffectivity, "progress current differs from the selected version")
	f.done()

	// A coherent transition of another lineage, with its own fence stored.
	tr := *terminal.selection.transition
	tr.old.lineage, tr.target.lineage = RootRecoveryAuthority, RootRecoveryAuthority
	fence, err := m.fence(tr, false)
	require.NoError(t, err)
	foreign := terminal.selection
	foreign.transition = &tr
	src = &claudeC7C8Source{lineages: []RootLineage{lineage}, selected: map[RootLineage]nativeRootSelection{lineage: foreign}}
	f = claudeC7C8Build(t, 0, claudeC7C8Puts(terminal.fields, foreign.fenceKey, fence), src)
	_, err = claudeC7C8Local(f, lineage)
	require.ErrorIs(t, err, ErrRootEffectivity, "transition of another lineage")
	f.done()
}

// The returned progress is a copy; a consumer cannot alter the source's.
func TestQualClaudeC7C8ReturnedTransitionIsDetached(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, RootFenceTerminal, false, claudeC7C8Key("detached"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	got, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	require.NotNil(t, got.Read.Transition)
	source := f.src.selected[RootDrwaAuthAdmin].progress
	oldHash := bytes.Clone(source.Old.Hash)
	require.NotSame(t, source, got.Read.Transition)
	got.Read.Transition.Phase = RootFenceDisseminating
	got.Read.Transition.FenceACK[0] = 9
	got.Read.Transition.Old.Hash[0] ^= 0xff
	require.Equal(t, RootFenceTerminal, source.Phase)
	require.Equal(t, uint32(0), source.FenceACK[0])
	require.Equal(t, oldHash, source.Old.Hash)
}

// The live store must agree on the version body and on the current pointer.
func TestQualClaudeC7C8LiveRecordsMustMatch(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("live-records"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	for name, key := range map[string][]byte{"version body": l.fields.versionKey, "current pointer": l.fields.currentKey} {
		qualRecordPut(t, f.store, key, []byte("claude c7c8 changed fixture datum"))
		_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
		require.ErrorIs(t, err, ErrRootEffectivity, name)
		require.NoError(t, f.store.RevertToSnapshot(0))
		_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
		require.NoError(t, err, name)
	}
}

// A live store without the system account refuses instead of dereferencing.
func TestQualClaudeC7C8LiveSystemAccountRequired(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("live-account"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	require.NoError(t, f.store.RemoveAccount(core.SystemAccountAddress))
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.NoError(t, f.store.RevertToSnapshot(0))
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
}

// A read is bound to the exact selected predecessor and root it was given.
func TestQualClaudeC7C8ReadBindsToContext(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("bound-context"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	ctx, err := f.r.context()
	require.NoError(t, err)
	_, err = f.r.read(ctx, RootDrwaAuthAdmin)
	require.NoError(t, err)
	other := ctx.clone()
	other.predecessor = r04TestDigest("claude c7c8 other predecessor")
	_, err = f.r.read(other, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity, "predecessor")
	other = ctx.clone()
	other.root = r04TestDigest("claude c7c8 other root")
	_, err = f.r.read(other, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity, "root")
}

// The context itself rechecks the native execution chain: an empty applicable
// roster is not an OPEN clearance once the selected parent no longer matches.
func TestQualClaudeC7C8ContextRechecksNativeChain(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("recheck"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	f.src.lineages = []RootLineage{}
	_, err := claudeC7C8Open(f)
	require.NoError(t, err)
	require.Equal(t, 1, f.src.rosterCalls)
	f.setResultRoot(r04TestDigest("claude c7c8 other execution root"))
	_, err = claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.Equal(t, 1, f.src.rosterCalls, "no roster read without a verified context")
}

// With an expired block scope the roster source is never consulted.
func TestQualClaudeC7C8OpenContextFailureNeverReachesSource(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("expired"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	f.src.lineages = []RootLineage{}
	// Control: before the scope expires the same OPEN read is accepted.
	_, err := claudeC7C8Open(f)
	require.NoError(t, err)
	require.Equal(t, 1, f.src.rosterCalls)
	active := f.r.prior.active
	f.r.prior.active = nil
	_, err = claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.Equal(t, 1, f.src.rosterCalls, "no roster read after expiry")
	f.r.prior.active = active
	_, err = claudeC7C8Open(f)
	require.NoError(t, err, "restored")
}

// A roster returned together with an error is unavailable, not empty.
func TestQualClaudeC7C8RosterErrorRefused(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("roster-error"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	f.src.lineages = []RootLineage{}
	// Control: the same empty roster without an error is accepted.
	_, err := claudeC7C8Open(f)
	require.NoError(t, err)
	f.src.lineagesErr = errors.New("labelled roster unavailable")
	_, err = claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity)
	f.src.lineagesErr = nil
	_, err = claudeC7C8Open(f)
	require.NoError(t, err, "restored")
}

// All three lineages are admissible together; a fourth roster entry is
// refused before any lineage is read.
func TestQualClaudeC7C8RosterBound(t *testing.T) {
	m := r04TestMapping(t, 4096)
	all := []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance}
	src := &claudeC7C8Source{lineages: all, selected: map[RootLineage]nativeRootSelection{}}
	var puts [][2][]byte
	for _, lineage := range all {
		l := claudeC7C8Records(t, m, lineage, 0, false, claudeC7C8Key(string([]byte{'L', byte('0' + lineage)})))
		src.selected[lineage] = l.selection
		puts = append(puts, l.puts()...)
	}
	f := claudeC7C8Build(t, 0, puts, src)
	defer f.done()
	got, err := claudeC7C8Open(f)
	require.NoError(t, err)
	require.Equal(t, all, got.Required)
	require.Len(t, got.Reads, 3)
	require.Equal(t, 3, f.src.rootCalls)
	f.src.lineages = append(append([]RootLineage{}, all...), RootNetworkGovernance+1)
	_, err = claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.Equal(t, 3, f.src.rootCalls, "no lineage read for an over-long roster")
}

// Every required lineage must be readable; one unreadable lineage refuses.
func TestQualClaudeC7C8OpenRefusesUnreadableLineage(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("unreadable"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	_, err := claudeC7C8Open(f)
	require.NoError(t, err)
	for _, roster := range [][]RootLineage{{RootDrwaAuthAdmin, RootRecoveryAuthority}, {RootRecoveryAuthority}} {
		f.src.lineages = roster
		_, err = claudeC7C8Open(f)
		require.ErrorIs(t, err, ErrRootEffectivity)
	}
}

// Terminal progress requires a clear local fence. A valid locally active
// transition may still be observed locally but must refuse OPEN.
func TestQualClaudeC7C8OpenRefusesLocallyActiveFence(t *testing.T) {
	m := r04TestMapping(t, 4096)
	for _, tc := range []struct {
		name         string
		phase        RootFencePhase
		active       bool
		localRefused bool
		openRefused  bool
	}{
		{"terminal clear control", RootFenceTerminal, false, false, false},
		{"contradictory terminal active", RootFenceTerminal, true, true, true},
		{"valid active transition", RootFenceCurrentConvergence, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, tc.phase, tc.active, claudeC7C8Key("active-terminal"))
			f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
			defer f.done()
			unchanged := r57RootSourceStateUnchanged(t, f.store)
			got, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
			unchanged()
			if tc.localRefused {
				require.ErrorIs(t, err, ErrRootEffectivity)
				require.Equal(t, RootLocalEffectivityRead{}, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.active, got.LocalActive)
				require.NotNil(t, got.Read.Transition)
				require.Equal(t, tc.phase, got.Read.Transition.Phase)
			}
			unchanged = r57RootSourceStateUnchanged(t, f.store)
			opened, err := claudeC7C8Open(f)
			unchanged()
			if tc.openRefused {
				require.ErrorIs(t, err, ErrRootEffectivity)
				require.Equal(t, RootEffectivitySnapshot{}, opened)
			} else {
				require.NoError(t, err)
				require.Len(t, opened.Reads, 1)
				require.Equal(t, RootFenceTransition, opened.Reads[0].Kind)
				require.Equal(t, []RootLineage{RootDrwaAuthAdmin}, opened.Required)
				require.Equal(t, []RootEffectivityRead{got.Read}, opened.Reads)
			}
		})
	}
}

// The metachain is never a local root-fence locus, even where a native
// metachain context and records would otherwise read.
func TestQualClaudeC7C8MetachainLocusRefused(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("metachain"))
	src := &claudeC7C8Source{lineages: []RootLineage{RootDrwaAuthAdmin}, selected: map[RootLineage]nativeRootSelection{RootDrwaAuthAdmin: l.selection}}
	f := claudeC7C8Build(t, core.MetachainShardId, l.puts(), src)
	defer f.done()
	ctx, err := f.r.context()
	require.NoError(t, err)
	require.Equal(t, core.MetachainShardId, ctx.shard)
	_, err = f.r.read(ctx, RootDrwaAuthAdmin)
	require.NoError(t, err, "fixture reads; only the locus guard refuses")
	_, err = f.r.ReadVerifiedLocalRootEffectivity(core.MetachainShardId, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity)
}

// A typed-nil root owner is not a typed capability: no classified check is
// constructed and the host read refuses without dereferencing it.
func TestQualClaudeC7C8HostTypedNilRootOwner(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	token, hash := f.genesis.body.token, f.genesis.hash
	facts := f.host
	snapshot := qualF3RootSnapshot()
	snapshot.Token, snapshot.Epoch, snapshot.CEBHash = token, 1, hash
	snapshot.Required, snapshot.Reads = snapshot.Required[:1], snapshot.Reads[:1]
	typed := &qualR57TypedRequalificationRoots{&qualR41RequalificationRoots{qualRequalificationHost: facts}, &qualF3RootReader{snapshot: snapshot}}
	accepts := func(name string) {
		t.Helper()
		// Control: the same literal host with a non-nil typed owner.
		host := &nativeRequalificationHost{f.owner.current, facts, facts, facts, typed}
		require.NotNil(t, host.rootEffectivityReader(), name)
		got, err := host.ReadVerifiedRootEffectivity(token, 1, hash)
		require.NoError(t, err, name)
		require.Equal(t, snapshot, got, name)
		f.owner.host = host
		q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
		require.NoError(t, err, name)
		require.NotNil(t, q.rootCheck, name)
		require.Same(t, host, q.rootCheck.reader, name)
	}
	accepts("control")
	var typedNil *qualR57TypedRequalificationRoots
	host := &nativeRequalificationHost{f.owner.current, facts, facts, facts, typedNil}
	require.Nil(t, host.rootEffectivityReader())
	got, err := host.ReadVerifiedRootEffectivity(token, 1, hash)
	require.Equal(t, ErrRootEffectivity, err)
	require.Equal(t, RootEffectivitySnapshot{}, got)
	f.owner.host = host
	q, err := NewSetupCurrentFenceVerifier(f.owner, 4, 64)
	require.NoError(t, err)
	require.Nil(t, q.rootCheck)
	accepts("restored")
}

type claudeC7C8WritingRoots struct {
	*qualR57TypedRequalificationRoots
	write func()
}

func (r *claudeC7C8WritingRoots) IsInterfaceNil() bool { return r == nil }

func (r *claudeC7C8WritingRoots) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {
	r.write()
	return r.qualR57TypedRequalificationRoots.ReadVerifiedRootEffectivity(token, epoch, hash)
}

// The typed observation stays inside the host's read-only native boundary:
// a root owner that writes is refused with the reader's own identity.
func TestQualClaudeC7C8HostReadOnlyBoundary(t *testing.T) {
	f := newQualRecovery(t, "OPEN", scopedPA)
	token, hash := f.genesis.body.token, f.genesis.hash
	facts := f.host
	snapshot := qualF3RootSnapshot()
	snapshot.Token, snapshot.Epoch, snapshot.CEBHash = token, 1, hash
	snapshot.Required, snapshot.Reads = snapshot.Required[:1], snapshot.Reads[:1]
	typed := &qualR57TypedRequalificationRoots{&qualR41RequalificationRoots{qualRequalificationHost: facts}, &qualF3RootReader{snapshot: snapshot}}
	journal := f.node.store.JournalLen()
	writes := false
	roots := &claudeC7C8WritingRoots{typed, func() {
		if writes {
			qualRecordPut(t, f.node.store, []byte("claude-c7c8-root-owner-write"), []byte("labelled write"))
		}
	}}
	host, err := newNativeRequalificationHost(f.owner.current, facts, facts, facts, roots)
	require.NoError(t, err)
	got, err := host.ReadVerifiedRootEffectivity(token, 1, hash)
	require.NoError(t, err)
	require.Equal(t, snapshot, got)
	writes = true
	got, err = host.ReadVerifiedRootEffectivity(token, 1, hash)
	// A read-only owner that wrote changed this node's own native state
	// under the read: node-local with the sentinel kept, never the public
	// refusal (lane I2, verifyReadOnlyNativeState, entry 316).
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, RootEffectivitySnapshot{}, got)
	require.NoError(t, f.node.store.RevertToSnapshot(journal))
}

// Each link of the classified OPEN owner graph is required (C7 STOP and the
// construction identities). Every perturbation is restored and the complete
// graph re-verified, so each refusal is attributable to one link.
func TestQualClaudeC7C8NativeOpenOwnerGraphRefusals(t *testing.T) {
	newGate := func() *LocalDependencyGate {
		gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: qualContainmentStore(t), Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
		require.NoError(t, err)
		require.NoError(t, gate.InstallCEBDecoder())
		return gate
	}
	gate := newGate()
	boundary, err := NewRollbackContainment(gate.codec.state.accounts)
	require.NoError(t, err)
	host := &r38RootReadingHost{qualRequalificationHost: &qualRequalificationHost{}, qualF3RootReader: &qualF3RootReader{}}
	r := &requalificationRecords{gate: gate, host: host}
	v, err := NewSetupCurrentFenceVerifier(r, 3, 64)
	require.NoError(t, err)
	require.NotNil(t, v.rootCheck)
	r.current = &currentLifecycleReader{current: gate.current, boundary: boundary}
	r.gas = &governedActionRecords{codec: gate.codec, boundary: boundary, requalification: r}
	r.recovery = &programmeRecoveryRecords{requal: r, host: &qualRecoveryHost{}}
	r.gas.recovery = r.recovery
	o := &SetupOperations{}
	o.args.Origin = &SetupOrigin{codec: gate.codec, args: ArgsSetupOrigin{Seal: &LifecycleSealOrigin{args: ArgsLifecycleSealOrigin{Dependencies: gate}}}}
	require.NoError(t, o.verifyNativeOpenFenceOwner(v))

	other := newGate()
	otherBoundary, err := NewRollbackContainment(gate.codec.state.accounts)
	require.NoError(t, err)
	refuse := func(name string, change func(), restore func()) {
		t.Helper()
		change()
		require.ErrorIs(t, o.verifyNativeOpenFenceOwner(v), ErrSetupOpenFence, name)
		restore()
		require.NoError(t, o.verifyNativeOpenFenceOwner(v), name+" restored")
	}
	check := v.rootCheck
	refuse("no typed root check (C7 STOP)", func() { v.rootCheck = nil }, func() { v.rootCheck = check })
	current := r.current
	refuse("no current reader", func() { r.current = nil }, func() { r.current = current })
	refuse("no gate", func() { r.gate = nil }, func() { r.gate = gate })
	dependencies := gate.current
	refuse("no gate dependencies (gate only)", func() { gate.current = nil }, func() { gate.current = dependencies })
	refuse("no current dependencies (reader only)", func() { r.current.current = nil }, func() { r.current.current = dependencies })
	// The current/gate identity link (setupNativeOpenFence.go:17) refuses either
	// single-field change above, so the gate nil check alone is attributable
	// only when both sides are absent together; that pair is the minimal change.
	refuse("no gate dependencies (paired with reader, isolates the nil check)",
		func() { gate.current, r.current.current = nil, nil },
		func() { gate.current, r.current.current = dependencies, dependencies })
	codec := gate.codec
	refuse("no gate codec", func() { gate.codec = nil }, func() { gate.codec = codec })
	refuse("no gate state", func() { gate.codec = &registrationRecords{} }, func() { gate.codec = codec })
	gas := r.gas
	refuse("no gas records", func() { r.gas = nil }, func() { r.gas = gas })
	refuse("no gas codec", func() { r.gas.codec = nil }, func() { r.gas.codec = codec })
	refuse("no gas state", func() { r.gas.codec = &registrationRecords{} }, func() { r.gas.codec = codec })
	refuse("no host", func() { r.host = nil }, func() { r.host = host })
	refuse("other current dependencies", func() { r.current.current = &currentLocalDependencies{} },
		func() { r.current.current = dependencies })
	refuse("other gas boundary", func() { r.gas.boundary = otherBoundary }, func() { r.gas.boundary = boundary })
	recovery := r.recovery
	refuse("no recovery", func() { r.recovery = nil }, func() { r.recovery = recovery })
	recoveryHost := recovery.host
	refuse("no recovery host", func() { recovery.host = nil }, func() { recovery.host = recoveryHost })
	refuse("gas names another requalification", func() { r.gas.requalification = &requalificationRecords{} },
		func() { r.gas.requalification = r })
	refuse("recovery names another requalification", func() { recovery.requal = &requalificationRecords{} },
		func() { recovery.requal = r })
	refuse("gas names another recovery", func() { r.gas.recovery = &programmeRecoveryRecords{} },
		func() { r.gas.recovery = recovery })
	seal := o.args.Origin.args.Seal
	refuse("origin of other dependencies", func() { seal.args.Dependencies = other }, func() { seal.args.Dependencies = gate })
	refuse("gate on other accounts", func() { gate.codec = other.codec }, func() { gate.codec = codec })
	refuse("gas on other accounts", func() { r.gas.codec = other.codec }, func() { r.gas.codec = codec })

	require.ErrorIs(t, o.verifyNativeOpenFenceOwner((*SetupCurrentFenceVerifier)(nil)), ErrSetupOpenFence)
	require.ErrorIs(t, o.verifyNativeOpenFenceOwner(&SetupCurrentFenceVerifier{reader: (*requalificationRecords)(nil), rootCheck: check}), ErrSetupOpenFence)
}

// An expected fence that the codec cannot encode is the codec's refusal; the
// reader returns it rather than reporting a stored-record mismatch.
func TestQualClaudeC7C8UnencodableFenceSurfacesCodecRefusal(t *testing.T) {
	m := r04TestMapping(t, 4096)
	key := claudeC7C8Key("unencodable")
	// build differs between the cases only in the labelled set ID length.
	build := func(setIDLen int) (*claudeC7C8Fixture, error) {
		t.Helper()
		oldDraft, _, nextDraft := r04TestDraft(t, m, RootDrwaAuthAdmin)
		setID := bytes.Repeat([]byte{'s'}, setIDLen)
		oldDraft.setID = setID
		oldFields, err := m.version(oldDraft)
		require.NoError(t, err)
		nextDraft.setID = setID
		nextDraft.predecessor = &oldFields.ref
		nextFields, err := m.version(nextDraft)
		require.NoError(t, err)
		p := qualF3RootProgress(RootDrwaAuthAdmin, RootFenceTerminal)
		p.TransitionID = r04TestDigest("claude c7c8 transition fixture")
		p.Old, p.Target, p.Current = oldFields.ref.version, nextFields.ref.version, nextFields.ref.version
		tr := r04TransitionFields{p.TransitionID, oldFields.ref, nextFields.ref}
		fence, fenceErr := m.fence(tr, false)
		if fenceErr != nil {
			fence = []byte("labelled unrelated fence datum")
		}
		sel := nativeRootSelection{version: nextDraft, versionKey: nextFields.versionKey,
			identityKey: nextFields.identityKey, currentKey: nextFields.currentKey, fenceKey: key, progress: &p, transition: &tr}
		src := &claudeC7C8Source{lineages: []RootLineage{RootDrwaAuthAdmin}, selected: map[RootLineage]nativeRootSelection{RootDrwaAuthAdmin: sel}}
		return claudeC7C8Build(t, 0, claudeC7C8Puts(nextFields, key, fence), src), fenceErr
	}
	// Control: an encodable set ID with its stored fence is accepted.
	f, fenceErr := build(64)
	require.NoError(t, fenceErr, "control precondition: the fence frame is encodable")
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err, "control")
	f.done()
	f, fenceErr = build(2000)
	require.ErrorIs(t, fenceErr, errInvalidRegistrationRecord, "fixture precondition: the fence frame exceeds the codec bound")
	defer f.done()
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
}

// claudeC7C8LiveHook marks the start of the live-store concordance read; the
// prior-root read opens the detached trie and never loads an account.
type claudeC7C8LiveHook struct {
	state.AccountsAdapter
	onLive func()
}

func (s *claudeC7C8LiveHook) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if s.onLive != nil {
		s.onLive()
	}
	return s.AccountsAdapter.GetExistingAccount(address)
}

// The native execution chain is rechecked after the prior-root read and again
// after the live read; a change confined to either window refuses.
func TestQualClaudeC7C8EachReadRechecksNativeChain(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("recheck-windows"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	hook := &claudeC7C8LiveHook{AccountsAdapter: f.r.prior.codec.state.accounts}
	f.r.prior.codec.state = &protectedState{accounts: hook}
	_, err := claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	other := r04TestDigest("claude c7c8 other execution root")
	f.src.onRoot = func() { f.setResultRoot(other) }
	hook.onLive = func() { f.setResultRoot(f.root) }
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity, "changed between the source selection and the live read")
	// The refusal may precede the live read, so restore the parent explicitly
	// and confirm the read clears before opening the second window.
	f.src.onRoot, hook.onLive = nil, nil
	f.setResultRoot(f.root)
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
	hook.onLive = func() { f.setResultRoot(other) }
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.ErrorIs(t, err, ErrRootEffectivity, "changed from the live read on")
	hook.onLive = nil
	f.setResultRoot(f.root)
	_, err = claudeC7C8Local(f, RootDrwaAuthAdmin)
	require.NoError(t, err)
}

// The selected parent must be the same at the end of an OPEN read as at its
// start: neither another execution root of that parent nor another parent of
// the same height is accepted, even when each is natively consistent.
func TestQualClaudeC7C8ParentStableAcrossOpenRead(t *testing.T) {
	m := r04TestMapping(t, 4096)
	l := claudeC7C8Records(t, m, RootDrwaAuthAdmin, 0, false, claudeC7C8Key("stable-parent"))
	f := claudeC7C8Single(t, l, RootDrwaAuthAdmin)
	defer f.done()
	f.src.lineages = []RootLineage{}
	active := f.r.prior.active
	restore := func() {
		f.src.onRoster = nil
		f.r.prior.active = active
		f.setResultRoot(f.root)
		_, err := claudeC7C8Open(f)
		require.NoError(t, err)
	}
	restore()

	f.src.onRoster = func() {
		f.r.prior.active = &holderPriorContext{executing: active.executing, predecessor: active.predecessor, root: f.rootBefore}
		f.setResultRoot(f.rootBefore)
	}
	_, err := claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity, "another execution root of the same parent")
	restore()

	alt := &block.HeaderV3{ShardID: f.tip.GetShardID(), Nonce: f.tip.GetNonce(), Round: f.tip.GetRound(), Epoch: f.tip.GetEpoch(),
		ChainID: []byte("unit-chain"), RandSeed: []byte("claude c7c8 alternative parent")}
	altHash, err := core.CalculateHash(f.r.prior.codec.marshaller, f.r.prior.codec.hasher, alt)
	require.NoError(t, err)
	f.src.onRoster = func() {
		f.r.prior.active = &holderPriorContext{executing: active.executing, predecessor: altHash, root: f.root}
		f.setParent(alt, altHash, f.root)
	}
	_, err = claudeC7C8Open(f)
	require.ErrorIs(t, err, ErrRootEffectivity, "another parent of the same height")
	restore()
}
