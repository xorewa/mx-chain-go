package drwa

import (
	"bytes"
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
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Entry 253: synthetic native history bytes only. The account roots, hashes,
// local execution owner and trie traversal are real. The source does not
// supply finality, certify original execution, or admit an operation.
type initialShardHistoryFixtureSource struct {
	*sp222Source
	*retainedMetaFixture
	afterRead func()
}

func (s *initialShardHistoryFixtureSource) RetainedMetaHeader(hash []byte) ([]byte, error) {
	raw, err := s.retainedMetaFixture.RetainedMetaHeader(hash)
	if s.afterRead != nil {
		s.afterRead()
	}
	return raw, err
}

func (s *initialShardHistoryFixtureSource) IsInterfaceNil() bool { return s == nil }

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
		local: local, clock: clock, metas: []*block.MetaBlockV3{origin, tip}}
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
	// The supplied synthetic meta evidence can be structurally complete
	// while a historical state root is unavailable or lacks the actual
	// INITIAL inventory. Neither is evidence of nonmembership.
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
		require.ErrorIs(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, tipHash), ErrFinalityImport)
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
