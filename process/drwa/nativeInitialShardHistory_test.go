package drwa

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Entry 253: synthetic native history bytes only. The account roots, hashes,
// local execution owner and trie traversal are real. The source does not
// supply finality, certify original execution, or admit an operation.
type initialShardHistoryFixtureSource struct {
	*sp222Source
	*retainedMetaFixture
	afterRead     func()
	afterReadHash func([]byte)
	cursor        []byte
	pending       map[string][]byte
}

type x58UnavailableShardCursorWriter struct {
	*initialShardHistoryFixtureSource
}

func (*x58UnavailableShardCursorWriter) WriteInitialShardHistoryCursor([]byte) error {
	return ErrFinalityImport
}

func (s *initialShardHistoryFixtureSource) RetainedMetaHeader(hash []byte) ([]byte, error) {
	raw, err := s.retainedMetaFixture.RetainedMetaHeader(hash)
	if s.afterRead != nil {
		s.afterRead()
	}
	if s.afterReadHash != nil {
		s.afterReadHash(hash)
	}
	return raw, err
}

func (s *initialShardHistoryFixtureSource) IsInterfaceNil() bool { return s == nil }

func (s *initialShardHistoryFixtureSource) ReadInitialShardHistoryCursor() ([]byte, error) {
	if len(s.cursor) == 0 {
		return nil, storage.ErrKeyNotFound
	}
	return bytes.Clone(s.cursor), nil
}

func (s *initialShardHistoryFixtureSource) WriteInitialShardHistoryCursor(raw []byte) error {
	s.cursor = bytes.Clone(raw)
	return nil
}

func shardPendingFixtureKey(identity, target []byte) string {
	return string(identity) + string(target)
}

func (s *initialShardHistoryFixtureSource) ReadInitialShardPendingCarrier(identity, target []byte) ([]byte, error) {
	raw, ok := s.pending[shardPendingFixtureKey(identity, target)]
	if !ok {
		return nil, storage.ErrKeyNotFound
	}
	return bytes.Clone(raw), nil
}

func (s *initialShardHistoryFixtureSource) WriteInitialShardPendingCarrier(identity, target, carrier []byte) error {
	if s.pending == nil {
		s.pending = make(map[string][]byte)
	}
	s.pending[shardPendingFixtureKey(identity, target)] = bytes.Clone(carrier)
	return nil
}

func (s *initialShardHistoryFixtureSource) RemoveInitialShardPendingCarrier(identity, target []byte) error {
	delete(s.pending, shardPendingFixtureKey(identity, target))
	return nil
}

type initialShardHistoryFixture struct {
	f        *FinalityImport
	ctx      *HeaderTimeContext
	source   *initialShardHistoryFixtureSource
	binding  NativeInitialPlaneBinding
	previous []byte
	tip      []byte
	origin   []byte
	legacy   []byte
	roots    [][]byte
	anchor   *metaRegistryAnchor
	local    *state.AccountsDB
	clock    *qualUnboundHeaderTime
	metas    []*block.MetaBlockV3
	header   data.HeaderHandler
	hash     []byte
}

func newInitialShardHistoryFixture(t *testing.T, references bool) *initialShardHistoryFixture {
	t.Helper()
	const shard = uint32(1)
	cfg, backing := qualContainmentArgs(t)
	meta, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(meta)
	require.NoError(t, err)
	minimum := qualDRWADevelopmentMinimumGenesis(t)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: meta}).provisionMinimumGenesis(minimum)
	}))
	genesisRoot, err := meta.Commit()
	require.NoError(t, err)
	update := func(db state.AccountsAdapter, value string) []byte {
		a, e := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-history-fixture"), []byte(value)))
		require.NoError(t, db.SaveAccount(a))
		root, e := db.Commit()
		require.NoError(t, e)
		return root
	}
	legacyRoot := update(meta, "legacy")
	originRoot := update(meta, "origin")
	localCfg, _ := qualContainmentArgs(t, backing)
	local, err := state.NewAccountsDB(localCfg)
	require.NoError(t, err)
	localRoot := update(local, "local")
	t.Cleanup(func() { _ = local.Close(); _ = meta.Close() })

	n := newSP222Node(t, shard, true)
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = local, cfg.Marshaller, cfg.Hasher
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientEvidenceBytes, args.RecipientProofTrieDepth = 64*1024, 5 // synthetic fixture allowance, not a selection
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.Validator, err = nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: cfg.Hasher, Marshalizer: cfg.Marshaller, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	chainID := []byte("unit-chain")
	genesis := &block.MetaBlock{Nonce: 0, Round: 1, ChainID: chainID, RootHash: genesisRoot, RandSeed: []byte("g")}
	deployment := f2InitialDeploymentFixture(t, args, genesis, chainID)
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	args.HolderPriorDomain = deployment.Domain
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
		MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes,
	}, DomainSource: deployment.Domain, ChainID: chainID}

	source := &initialShardHistoryFixtureSource{sp222Source: n.src, retainedMetaFixture: &retainedMetaFixture{raw: map[string][]byte{}}}
	args.Source = source
	retain := func(h data.HeaderHandler) []byte {
		raw, e := args.Marshaller.Marshal(h)
		require.NoError(t, e)
		hash := args.Hasher.Compute(string(raw))
		source.raw[string(hash)] = raw
		return hash
	}
	gh := retain(genesis)
	legacy := &block.MetaBlock{Nonce: 1, Round: 2, ChainID: chainID, RootHash: legacyRoot,
		PrevHash: gh, PrevRandSeed: genesis.RandSeed, RandSeed: []byte("l")}
	lh := retain(legacy)
	result := func(h data.HeaderHandler, hash, root []byte) *block.MetaExecutionResult {
		return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: hash, HeaderNonce: h.GetNonce(), HeaderEpoch: h.GetEpoch(), HeaderRound: h.GetRound(), RootHash: root,
		}}}
	}
	oldResult := result(legacy, lh, legacyRoot)
	origin := &block.MetaBlockV3{Nonce: 2, Round: 3, ChainID: chainID,
		PrevHash: lh, PrevRandSeed: legacy.RandSeed, RandSeed: []byte("o"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: oldResult.ExecutionResult}}
	oh := retain(origin)
	executed := result(origin, oh, originRoot)
	tip := &block.MetaBlockV3{Nonce: 3, Round: 4, ChainID: chainID,
		PrevHash: oh, PrevRandSeed: origin.RandSeed, RandSeed: []byte("t"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: executed.ExecutionResult},
		ExecutionResults:    []*block.MetaExecutionResult{executed}}
	th := retain(tip)

	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	localGenesis := &block.Header{ShardID: shard, RootHash: localRoot}
	require.NoError(t, chain.SetGenesisHeader(localGenesis))
	localGenesisHash, err := core.CalculateHash(args.Marshaller, args.Hasher, localGenesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(localGenesisHash)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: localRoot,
	}})
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	f, err := NewFinalityImport(args)
	require.NoError(t, err)
	// Select the actual existing native data reader constructor. No policy
	// or authority is installed in this isolated history-data fixture.
	f.holderPrior = newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, f.holderPrior)
	var refs [][]byte
	previous := th
	if references {
		refs = [][]byte{th}
		previous = oh
	}
	h := n.next(false, refs...)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, f.BeginBlock(h, n.hash(h)))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx); f.EndBlock(false) })
	binding, err := f.nativeInitialShardHistoryBinding(ctx)
	require.NoError(t, err)
	return &initialShardHistoryFixture{f: f, ctx: ctx, source: source, binding: binding,
		previous: previous, tip: th, origin: oh, legacy: lh, roots: [][]byte{originRoot, legacyRoot, genesisRoot},
		anchor: &metaRegistryAnchor{candidateHash: binding.Executing, metaHash: th, executedHash: oh,
			root: originRoot, nonce: 2, round: 3, epoch: 0},
		local: local, clock: clock, metas: []*block.MetaBlockV3{origin, tip}, header: h, hash: n.hash(h)}
}

func TestR17InitialShardHistoryData(t *testing.T) {
	for _, refs := range []bool{true, false} {
		t.Run(map[bool]string{true: "explicit-reference", false: "retained-anchor"}[refs], func(t *testing.T) {
			x := newInitialShardHistoryFixture(t, refs)
			root, err := x.local.RootHash()
			require.NoError(t, err)
			journal := x.local.JournalLen()
			require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
			if !refs {
				// The first V3 tip's last execution is the legacy
				// committed state; its unexecuted suffix proves no root.
				require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.origin))
			}
			// The data reader never supplies canonical INITIAL history.
			require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, x.binding), ErrFinalityImport)
			require.ErrorIs(t, (*FinalityImport)(nil).verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			initial := x.f.args.MetaControlInitial
			x.f.args.MetaControlInitial = nil
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			x.f.args.MetaControlInitial = initial
			deployment := x.f.args.InitialPlaneDeploymentIdentity
			x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return nil }
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			x.f.args.InitialPlaneDeploymentIdentity = deployment
			wrong := x.binding.clone()
			wrong.Shard++
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			wrong = x.binding.clone()
			wrong.Executing[0] ^= 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			wrong = x.binding.clone()
			wrong.Predecessor[0] ^= 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			wrong = x.binding.clone()
			wrong.Root[0] ^= 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			wrong = x.binding.clone()
			wrong.GenesisHash[0] ^= 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			wrong = x.binding.clone()
			wrong.InitialCommitment[0] ^= 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(nil, x.binding, x.previous), ErrFinalityImport)
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, nil), ErrFinalityImport)
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.binding.GenesisHash), ErrFinalityImport)
			// Every required retained native record is necessary.
			for _, hash := range [][]byte{x.tip, x.origin, x.legacy, x.binding.GenesisHash} {
				raw := x.source.raw[string(hash)]
				delete(x.source.raw, string(hash))
				require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
				x.source.raw[string(hash)] = []byte("unavailable native bytes")
				require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
				x.source.raw[string(hash)] = raw
			}
			saved := x.f.args.RecipientEvidenceBytes
			x.f.args.RecipientEvidenceBytes = 1
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			x.f.args.RecipientEvidenceBytes = 0
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			x.f.args.RecipientEvidenceBytes = saved
			x.f.args.Source = x.source.sp222Source
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			x.f.args.Source = x.source
			require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
			// One byte below the exact aggregate invocation charge refuses;
			// the authenticated cursor then finishes in another invocation.
			observed := 0
			x.source.afterReadHash = func(hash []byte) {
				observed += len(hash) + len(x.source.raw[string(hash)])
			}
			require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
			x.source.afterReadHash = nil
			_, executingRaw, _, readErr := x.f.ExecutingBlock()
			require.NoError(t, readErr)
			// Lane J2, old -> new (R-6, approved bound change): one byte below
			// the aggregate charge was incomplete and finished in another
			// invocation. Per-record and per-step metering under the per-type
			// bound: the same frame completes in this invocation.
			x.f.args.RecipientEvidenceBytes = observed + len(executingRaw) - 1
			require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
			x.f.args.RecipientEvidenceBytes = saved
			// Loss of actual evaluated-header ownership during the read.
			x.source.afterRead = func() { x.clock.End(x.ctx) }
			require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
			after, err := x.local.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, x.local.JournalLen())
		})
	}
}

func TestR17InitialShardHistoryCursorColdReplay(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	history := nativeInitialShardHistoryData{binding: x.binding, anchor: x.anchor}
	reads := 0
	x.source.afterRead = func() { reads++ }
	verify := func([]byte, bool) error { return nil }
	require.ErrorIs(t, r.resume(history, verify), ErrInitialHistoryIncomplete)
	require.Equal(t, 1, reads, "one invocation reads one ancestry record")
	require.NotEmpty(t, x.source.cursor, "progress is persisted outside the executing block")
	x.f.initialShardHistory = nil // cold reopen discards all trusted in-memory state
	completed := false
	for attempt := 0; attempt < 8; attempt++ {
		r.remaining = x.f.args.RecipientEvidenceBytes
		before := reads
		err := r.resume(history, verify)
		require.Equal(t, before+1, reads, "a replay or continuation reads one ancestor per call")
		if err == nil {
			completed = true
			break
		}
		require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
	}
	require.True(t, completed, "cold replay verifies the saved prefix then reaches genesis")
	readsAfterCompletion := reads
	r.remaining = x.f.args.RecipientEvidenceBytes
	require.NoError(t, r.resume(history, verify), "a completed cursor is idempotent for the same walk")
	require.Equal(t, readsAfterCompletion, reads, "completion does not reread pruned ancestry")
	x.f.initialShardHistory = nil
	x.source.cursor[0] ^= 1
	require.ErrorIs(t, r.resume(history, verify), ErrFinalityImport,
		"tampered progress cannot be used as completed history")
}

func TestX58R50ShardHistoryCursorRefusesOversizeAndWriteFailure(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	reader := &nativeInitialShardMetaReader{owner: x.f}
	_, err := reader.cursorIdentity(nativeInitialShardHistoryData{})
	require.ErrorIs(t, err, ErrFinalityImport)
	oversizedHistory := nativeInitialShardHistoryData{binding: x.binding, anchor: x.anchor}
	oversizedHistory.binding.Domain = bytes.Repeat([]byte{0x4d}, x.f.shardCursorMaxBytes())
	_, err = reader.cursorIdentity(oversizedHistory)
	require.ErrorIs(t, err, ErrFinalityImport)
	cursor := &initialShardHistoryCursor{Version: 1, Identity: bytes.Repeat([]byte{0x4a}, x.f.args.Hasher.Size()),
		Next:          bytes.Repeat([]byte{0x4b}, x.f.args.Hasher.Size()),
		CarriedDigest: bytes.Repeat([]byte{0x4c}, x.f.args.Hasher.Size())}
	oversized := *cursor
	oversized.Identity = bytes.Repeat([]byte{0x4a}, x.f.shardCursorMaxBytes())
	require.ErrorIs(t, x.f.saveShardHistoryCursor(&oversized), ErrFinalityImport)
	require.ErrorIs(t, x.f.updateShardCarriedDigest(cursor, nil, nil), ErrFinalityImport)
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{}}
	resultRaw, err := x.f.args.Marshaller.Marshal(result)
	require.NoError(t, err)
	require.NotEmpty(t, resultRaw)
	// Lane J2, old -> new (R-6): the carried result was bounded by the
	// AggregateBytes frame (RecipientEvidenceBytes = len-1 refused); it is a
	// native record, bounded by the per-type bound.
	large := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{RootHash: bytes.Repeat([]byte{0x52}, NativeHeaderMaxBytes)}}}
	require.ErrorIs(t, x.f.updateShardCarriedDigest(cursor, nil, large), ErrFinalityImport)
	require.Empty(t, x.source.cursor, "an oversized cursor cannot become retained progress")
	originalSource := x.f.args.Source
	x.f.args.Source = &x58UnavailableShardCursorWriter{initialShardHistoryFixtureSource: x.source}
	require.ErrorIs(t, x.f.saveShardHistoryCursor(cursor), ErrFinalityImport)
	x.f.args.Source = originalSource
	require.Empty(t, x.source.cursor, "a failed retention write cannot advance progress")
	require.NoError(t, x.f.saveShardHistoryCursor(cursor))
	var corrupted initialShardHistoryCursor
	require.NoError(t, json.Unmarshal(x.source.cursor, &corrupted))
	corrupted.Digest[0] ^= 1
	x.source.cursor, err = json.Marshal(&corrupted)
	require.NoError(t, err)
	_, err = x.f.loadShardHistoryCursor()
	require.ErrorIs(t, err, ErrFinalityImport, "a retained cursor with a changed digest cannot resume history")
}

func TestR17InitialShardHistoryAggregateBudgetResume(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	history := nativeInitialShardHistoryData{binding: x.binding, anchor: x.anchor}
	maxRecord := 0
	for hash, raw := range x.source.raw {
		maxRecord = max(maxRecord, len(hash)+len(raw))
	}
	x.f.args.RecipientEvidenceBytes = maxRecord + 1
	r := &nativeInitialShardMetaReader{owner: x.f, source: x.source}
	verify := func([]byte, bool) error { return nil }
	completed := false
	invocations := 0
	step := 2 * NativeRecordStepBytes(x.f.args.Hasher.Size())
	for range 12 {
		invocations++
		r.remaining = x.f.args.RecipientEvidenceBytes
		err := r.verify(history, verify)
		// Lane J2, old -> new (R-6): the charge was against the aggregate
		// allowance; it is now against the per-step allowance.
		require.Greater(t, step-r.remaining, 0)
		if err == nil {
			completed = true
			break
		}
		require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
		require.NotEmpty(t, x.source.cursor)
	}
	require.True(t, completed, "the full authenticated depth completes without a lag cutoff")
	// Lane J2, old -> new (R-6, approved bound change): was
	// GreaterOrEqual(invocations, 3), "one invocation cannot spend more than
	// the aggregate allowance". Each step now has its own per-type allowance,
	// so this depth completes in one invocation; steps bound an invocation.
	require.Equal(t, 1, invocations, "per-step metering: the full depth in one invocation")
}

func TestR17InitialShardHistoryLongAuthenticatedRestart(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	parent := x.metas[len(x.metas)-1]
	parentHash := bytes.Clone(x.tip)
	for nonce := uint64(4); nonce < 24; nonce++ {
		next := &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1,
			ChainID: bytes.Clone(parent.ChainID), PrevHash: parentHash,
			PrevRandSeed: bytes.Clone(parent.RandSeed), RandSeed: []byte{byte(nonce)},
			LastExecutionResult: parent.LastExecutionResult}
		require.NoError(t, x.f.args.Integrity.Verify(next))
		require.NoError(t, x.f.args.Validator.IsHeaderConstructionValid(next, parent))
		raw, err := x.f.args.Marshaller.Marshal(next)
		require.NoError(t, err)
		parentHash = x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(parentHash)] = raw
		parent = next
	}
	history := nativeInitialShardHistoryData{binding: x.binding, anchor: &metaRegistryAnchor{
		candidateHash: x.binding.Executing, metaHash: parentHash, executedHash: x.origin,
		root: x.roots[0], nonce: 2, round: 3, epoch: 0}}
	maxRecord := 0
	for hash, raw := range x.source.raw {
		maxRecord = max(maxRecord, len(hash)+len(raw))
	}
	x.f.args.RecipientEvidenceBytes = 8*maxRecord + 1
	r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	reads := 0
	x.source.afterRead = func() { reads++ }
	verify := func([]byte, bool) error { return nil }
	require.ErrorIs(t, r.verify(history, verify), ErrInitialHistoryIncomplete)
	require.Equal(t, NativeInitialHistoryStepsPerInvocation, reads)
	require.NotEmpty(t, x.source.cursor)
	x.f.initialShardHistory = nil // reopen from the durable checkpoint
	completed := false
	for attempt := 0; attempt < 8; attempt++ {
		r.remaining = x.f.args.RecipientEvidenceBytes
		before := reads
		err := r.verify(history, verify)
		require.LessOrEqual(t, reads-before, NativeInitialHistoryStepsPerInvocation)
		if err == nil {
			completed = true
			break
		}
		require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
	}
	require.True(t, completed, "the long authenticated history completes without a depth or storage-cap refusal")
}

func TestR17InitialShardHistoryPendingGrowthSpills(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	parents := map[uint64]*block.MetaBlockV3{2: x.metas[0], 3: x.metas[1]}
	hashes := map[uint64][]byte{2: x.origin, 3: x.tip}
	parent := x.metas[1]
	parentHash := bytes.Clone(x.tip)
	for nonce := uint64(4); nonce <= 40; nonce++ {
		next := &block.MetaBlockV3{Nonce: nonce, Round: nonce + 1,
			ChainID: bytes.Clone(parent.ChainID), PrevHash: parentHash,
			PrevRandSeed: bytes.Clone(parent.RandSeed), RandSeed: []byte{byte(nonce)},
			LastExecutionResult: parent.LastExecutionResult}
		if nonce >= 23 {
			target := nonce - 20
			prior := parents[target]
			root := x.roots[0]
			next.ExecutionResults = []*block.MetaExecutionResult{{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hashes[target], HeaderNonce: target,
					HeaderRound: prior.GetRound(), HeaderEpoch: prior.GetEpoch(), RootHash: root}}}}
		}
		require.NoError(t, x.f.args.Integrity.Verify(next))
		require.NoError(t, x.f.args.Validator.IsHeaderConstructionValid(next, parent))
		raw, err := x.f.args.Marshaller.Marshal(next)
		require.NoError(t, err)
		parentHash = x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(parentHash)] = raw
		parents[nonce], hashes[nonce] = next, parentHash
		parent = next
	}
	history := nativeInitialShardHistoryData{binding: x.binding, anchor: &metaRegistryAnchor{
		candidateHash: x.binding.Executing, metaHash: parentHash, executedHash: hashes[20],
		root: x.roots[0], nonce: 20, round: 21, epoch: 0}}
	maxRecord := 0
	for hash, raw := range x.source.raw {
		maxRecord = max(maxRecord, len(hash)+len(raw))
	}
	x.f.args.RecipientEvidenceBytes = 8*maxRecord + 1
	r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	verify := func([]byte, bool) error { return nil }
	for range 2 {
		r.remaining = x.f.args.RecipientEvidenceBytes
		require.ErrorIs(t, r.verify(history, verify), ErrInitialHistoryIncomplete)
		require.NotNil(t, x.f.initialShardHistory)
		require.LessOrEqual(t, len(x.f.initialShardHistory.carried), 1,
			"only the immediate predecessor result may remain live")
	}
	require.GreaterOrEqual(t, x.f.initialShardHistory.PendingCount, uint64(16))
	require.GreaterOrEqual(t, len(x.source.pending), 16)
	x.f.initialShardHistory = nil // reconstruct the large pending set from authenticated carriers
	completed := false
	for range 14 {
		r.remaining = x.f.args.RecipientEvidenceBytes
		err := r.verify(history, verify)
		if x.f.initialShardHistory != nil {
			require.LessOrEqual(t, len(x.f.initialShardHistory.carried), 1)
		}
		if err == nil {
			completed = true
			break
		}
		require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
	}
	require.True(t, completed)
	require.Empty(t, x.source.pending)
}

// SYNTHETIC TEST-ONLY: the pending carrier must be retained under the exact
// cursor and target, parse as a native meta header, and contain that target.
func TestX58R50InitialShardPendingCarrierRefusals(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
	cursor := &initialShardHistoryCursor{Identity: bytes.Clone(x.tip)}
	root, err := x.local.RootHash()
	require.NoError(t, err)
	journal := x.local.JournalLen()

	x.f.args.Source = x.source.sp222Source
	result, err := r.readShardPending(cursor, x.origin)
	require.NoError(t, err)
	require.Nil(t, result, "an uninstalled pending store supplies no result")
	x.f.args.Source = x.source

	key := shardPendingFixtureKey(cursor.Identity, x.origin)
	x.source.pending = map[string][]byte{key: {1}}
	_, err = r.readShardPending(cursor, x.origin)
	require.ErrorIs(t, err, ErrFinalityImport, "a short carrier hash is refused")

	x.source.pending[key] = bytes.Repeat([]byte{0x7f}, x.f.args.Hasher.Size())
	r.remaining = x.f.args.RecipientEvidenceBytes
	_, err = r.readShardPending(cursor, x.origin)
	require.ErrorIs(t, err, ErrFinalityImport, "an unavailable retained carrier is refused")

	malformed := []byte{0xff}
	malformedHash := x.f.args.Hasher.Compute(string(malformed))
	x.source.raw[string(malformedHash)] = malformed
	x.source.pending[key] = malformedHash
	r.remaining = x.f.args.RecipientEvidenceBytes
	_, err = r.readShardPending(cursor, x.origin)
	require.ErrorIs(t, err, ErrFinalityImport, "unparseable retained meta bytes are refused")

	canonical := bytes.Clone(x.source.raw[string(x.tip)])
	noncanonical := append(canonical, 0xf8, 0x07, 0x01) // TEST-ONLY unknown protobuf field 127.
	noncanonicalHash := x.f.args.Hasher.Compute(string(noncanonical))
	x.source.raw[string(noncanonicalHash)] = noncanonical
	x.source.pending[key] = noncanonicalHash
	r.remaining = x.f.args.RecipientEvidenceBytes
	_, err = r.readShardPending(cursor, x.origin)
	require.ErrorIs(t, err, ErrFinalityImport, "extra protobuf fields cannot stand for native bytes")

	otherKey := shardPendingFixtureKey(cursor.Identity, x.legacy)
	x.source.pending[otherKey] = bytes.Clone(x.tip)
	r.remaining = x.f.args.RecipientEvidenceBytes
	_, err = r.readShardPending(cursor, x.legacy)
	require.ErrorIs(t, err, ErrFinalityImport, "a carrier without the requested execution is refused")
	after, err := x.local.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, x.local.JournalLen())
}

func TestR17InitialShardHistoryCompleteRoots(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	read := func(a *metaRegistryAnchor, callback func([]byte, bool) error) error {
		r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		return r.verify(nativeInitialShardHistoryData{binding: x.binding, anchor: a}, callback)
	}
	var roots [][]byte
	verify := func(root []byte, genesis bool) error {
		roots = append(roots, bytes.Clone(root))
		require.Equal(t, len(roots) == 3, genesis)
		return nil
	}
	require.NoError(t, read(x.anchor, verify))
	require.Equal(t, x.roots, roots)
	require.ErrorIs(t, read(nil, verify), ErrFinalityImport)
	require.ErrorIs(t, read(x.anchor, nil), ErrFinalityImport)
	unavailable := errors.New("historical authenticated trie unavailable")
	for _, absent := range x.roots {
		require.ErrorIs(t, read(x.anchor, func(root []byte, _ bool) error {
			if bytes.Equal(root, absent) {
				return unavailable
			}
			return nil
		}), unavailable)
	}
	for _, change := range []func(*metaRegistryAnchor){
		func(a *metaRegistryAnchor) { a.candidateHash = x.binding.Predecessor },
		func(a *metaRegistryAnchor) { a.executedHash = x.legacy },
		func(a *metaRegistryAnchor) { a.root = x.roots[1] },
		func(a *metaRegistryAnchor) { a.epoch++ },
		func(a *metaRegistryAnchor) { a.round++ },
		func(a *metaRegistryAnchor) { a.nonce++ },
		func(a *metaRegistryAnchor) { a.metaHash = x.binding.GenesisHash },
	} {
		a := *x.anchor
		change(&a)
		require.ErrorIs(t, read(&a, func([]byte, bool) error { return nil }), ErrFinalityImport)
	}
	// Valid native encoding/hash alone is not complete committed history.
	// These synthetic tip variants are only inputs to the detached DATA
	// verifier, not candidates for canonical selection or execution.
	original := x.metas[1]
	for _, change := range []func(*block.MetaBlockV3){
		func(m *block.MetaBlockV3) { m.ExecutionResults = nil },
		func(m *block.MetaBlockV3) { m.ExecutionResults = append(m.ExecutionResults, m.ExecutionResults[0]) },
		func(m *block.MetaBlockV3) { m.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderRound++ },
		func(m *block.MetaBlockV3) { m.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderEpoch++ },
		func(m *block.MetaBlockV3) { m.ExecutionResults[0].ExecutionResult.BaseExecutionResult.RootHash = nil },
	} {
		raw, err := x.f.args.Marshaller.Marshal(original)
		require.NoError(t, err)
		m := &block.MetaBlockV3{}
		require.NoError(t, x.f.args.Marshaller.Unmarshal(m, raw))
		change(m)
		raw, err = x.f.args.Marshaller.Marshal(m)
		require.NoError(t, err)
		a := *x.anchor
		a.metaHash = x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(a.metaHash)] = raw
		require.ErrorIs(t, read(&a, func([]byte, bool) error { return nil }), ErrFinalityImport)
		delete(x.source.raw, string(a.metaHash))
	}
}

func TestR17InitialShardHistoryCommittedStateUnavailable(t *testing.T) {
	x := newInitialShardHistoryFixture(t, false)
	// R-8 M1: the INITIAL inventory and head nonmembership are read at the
	// metachain genesis root only. That root unavailable here is this
	// node's own storage: node-local, never a public refusal.
	restore := claudeFaultRoots(x, x.roots[2])
	lost := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
	require.ErrorIs(t, lost, vm.ErrDRWAExecution)
	restore()
	x.f.initialShardHistory = nil
	x.source.cursor = nil
	// A later metachain root is bound by the hash-linked headers and its
	// carried execution result, but its state is never opened: a shard
	// does not hold later metachain state, and the metachain store freeze
	// keeps the inventory unchanged in every later committed state. A root
	// lacking the inventory or unavailable here is therefore not read.
	localRoot, err := x.local.RootHash()
	require.NoError(t, err)
	for _, root := range [][]byte{localRoot, x.f.args.Hasher.Compute("unavailable fixture state")} {
		raw, err := x.f.args.Marshaller.Marshal(x.metas[1])
		require.NoError(t, err)
		tip := &block.MetaBlockV3{}
		require.NoError(t, x.f.args.Marshaller.Unmarshal(tip, raw))
		tip.ExecutionResults[0].ExecutionResult.BaseExecutionResult.RootHash = root
		tip.LastExecutionResult.ExecutionResult.BaseExecutionResult.RootHash = root
		raw, err = x.f.args.Marshaller.Marshal(tip)
		require.NoError(t, err)
		tipHash := x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(tipHash)] = raw
		// The second root is absent from every store, so acceptance shows
		// it is never opened; the first lacks the inventory and is not read.
		require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, tipHash))
		x.f.initialShardHistory = nil
		x.source.cursor = nil
		delete(x.source.raw, string(tipHash))
	}
	// The native execution owner must still refer to the exact serialized
	// header whose meta context was read.
	saved := x.f.header
	raw, err := x.f.args.Marshaller.Marshal(saved)
	require.NoError(t, err)
	replacement := &block.HeaderV3{}
	require.NoError(t, x.f.args.Marshaller.Unmarshal(replacement, raw))
	replacement.Round++
	x.source.afterRead = func() { x.f.header = replacement }
	require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
	x.source.afterRead = nil
	x.f.header = saved
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	after, err := x.local.RootHash()
	require.NoError(t, err)
	require.Equal(t, localRoot, after)
	require.Zero(t, x.local.JournalLen())
}

func TestR17InitialShardHistoryIdentityAndNativeDataRefusals(t *testing.T) {
	x := newInitialShardHistoryFixture(t, false)
	read := func(binding NativeInitialPlaneBinding, anchor *metaRegistryAnchor) error {
		r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		return r.verify(nativeInitialShardHistoryData{binding: binding, anchor: anchor}, func([]byte, bool) error { return nil })
	}
	// Both local and network genesis identities are independently required.
	initial := x.f.args.MetaControlInitial.Minimum.ProfileDigest
	x.f.args.MetaControlInitial.Minimum.ProfileDigest[0] ^= 1
	require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
	x.f.args.MetaControlInitial.Minimum.ProfileDigest = initial
	chain := x.f.args.HolderPriorChain
	genesisHash := bytes.Clone(chain.GetGenesisHeaderHash())
	chain.SetGenesisHeaderHash(x.f.args.Hasher.Compute("different local genesis fixture"))
	require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous), ErrFinalityImport)
	chain.SetGenesisHeaderHash(genesisHash)
	for _, change := range []func(*NativeInitialPlaneBinding){
		func(b *NativeInitialPlaneBinding) { b.Domain[0] ^= 1 },
		func(b *NativeInitialPlaneBinding) { b.GenesisRoot[0] ^= 1 },
	} {
		wrong := x.binding.clone()
		change(&wrong)
		require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, wrong, x.previous), ErrFinalityImport)
		require.ErrorIs(t, read(wrong, x.anchor), ErrFinalityImport)
	}
	// A broken retained native header is not an empty prefix, even if
	// the detached data source can name its byte digest.
	invalidRaw := []byte{0xff}
	a := *x.anchor
	a.metaHash = x.f.args.Hasher.Compute(string(invalidRaw))
	x.source.raw[string(a.metaHash)] = invalidRaw
	require.ErrorIs(t, read(x.binding, &a), ErrFinalityImport)
	delete(x.source.raw, string(a.metaHash))
	for _, change := range []func(*block.MetaBlockV3){
		func(m *block.MetaBlockV3) { m.ChainID = []byte("other synthetic chain") },
		func(m *block.MetaBlockV3) { m.Nonce++ },
	} {
		raw, err := x.f.args.Marshaller.Marshal(x.metas[1])
		require.NoError(t, err)
		tip := &block.MetaBlockV3{}
		require.NoError(t, x.f.args.Marshaller.Unmarshal(tip, raw))
		change(tip)
		raw, err = x.f.args.Marshaller.Marshal(tip)
		require.NoError(t, err)
		a := *x.anchor
		a.metaHash = x.f.args.Hasher.Compute(string(raw))
		x.source.raw[string(a.metaHash)] = raw
		require.ErrorIs(t, read(x.binding, &a), ErrFinalityImport)
		delete(x.source.raw, string(a.metaHash))
	}
	root, err := initialShardMetaRoot(&block.MetaBlock{}, x.legacy, nil, x.f.args.Hasher.Size())
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, root)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
}
