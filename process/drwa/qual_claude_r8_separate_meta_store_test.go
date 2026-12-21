package drwa

// R-8 regression (DESIGN_REVIEW_R2 R-8; ERROR_CLASS_RULES_r3 §1; design M1).
// A shard node and a metachain node have SEPARATE trie storage. As in
// production (genesis/process/genesisBlockCreator.go:493-540 builds every
// shard's genesis accounts over the node's own user-accounts trie storage and
// metaGenesisBlockCreator.go:158 commits the metachain genesis there), the
// shard store holds the metachain GENESIS state. Later metachain state
// changes exist only in the metachain store. Then one shard INITIAL-plane
// operation runs. The control uses one shared store, as the existing fixture.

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
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type claudeR8Source struct {
	*initialShardHistoryFixtureSource
	binding  NativeInitialPlaneBinding
	previous []byte
}

func (s *claudeR8Source) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *claudeR8Source) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}
func (s *claudeR8Source) VerifyNativeInitialCanonicalHistory(b NativeInitialPlaneBinding) error {
	if !b.equal(s.binding) {
		return ErrFinalityImport
	}
	return nil
}
func (s *claudeR8Source) VerifyNativeInitialPlaneHistory(NativeInitialPlaneBinding) error {
	return ErrInitialShardCanonicalHistoryUnavailable
}

// SYNTHETIC TEST-ONLY stand-ins for the factory's selected-meta predecessor,
// executed release and own-shard applicability. They succeed, so that the
// operation reaches the process-side metachain history walk (the R-8 site).
func (s *claudeR8Source) NativeSelectedMetaPredecessor(b NativeInitialPlaneBinding) ([]byte, error) {
	if !b.equal(s.binding) {
		return nil, ErrFinalityImport
	}
	return bytes.Clone(s.previous), nil
}
func (s *claudeR8Source) VerifyNativeInitialExecutedRelease(b NativeInitialPlaneBinding) error {
	if !b.equal(s.binding) {
		return ErrFinalityImport
	}
	return nil
}
func (s *claudeR8Source) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return ErrFinalityImport
}
func (s *claudeR8Source) VerifyNativeInitialOwnShardApplicability(*HeaderTimeContext, NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return nil
}

func newClaudeR8Fixture(t *testing.T, separate bool) (*initialShardHistoryFixture, [][]byte) {
	t.Helper()
	const shard = uint32(1)
	cfg, metaBacking := qualContainmentArgs(t)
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

	// The shard node's own trie storage.
	shardBacking := metaBacking
	if separate {
		_, shardBacking = qualContainmentArgs(t)
		// Genesis: the shard node writes the metachain genesis state into
		// its own user-accounts trie storage (genesisBlockCreator).
		replCfg, _ := qualContainmentArgs(t, shardBacking)
		repl, e := state.NewAccountsDB(replCfg)
		require.NoError(t, e)
		replBoundary, e := NewRollbackContainment(repl)
		require.NoError(t, e)
		require.NoError(t, replBoundary.Execute(func() (*vmcommon.VMOutput, error) {
			return nil, (&protectedState{accounts: repl}).provisionMinimumGenesis(minimum)
		}))
		replRoot, e := repl.Commit()
		require.NoError(t, e)
		require.Equal(t, genesisRoot, replRoot, "the shard holds the exact metachain genesis state")
		t.Cleanup(func() { _ = repl.Close() })
	}
	update := func(db state.AccountsAdapter, value string) []byte {
		a, e := db.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-history-fixture"), []byte(value)))
		require.NoError(t, db.SaveAccount(a))
		root, e := db.Commit()
		require.NoError(t, e)
		return root
	}
	// Metachain state changes after genesis: executed by the metachain only.
	legacyRoot := update(meta, "legacy")
	originRoot := update(meta, "origin")
	localCfg, _ := qualContainmentArgs(t, shardBacking)
	local, err := state.NewAccountsDB(localCfg)
	require.NoError(t, err)
	localRoot := update(local, "local")
	t.Cleanup(func() { _ = local.Close(); _ = meta.Close() })

	n := newSP222Node(t, shard, true)
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = local, cfg.Marshaller, cfg.Hasher
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientEvidenceBytes, args.RecipientProofTrieDepth = 64*1024, 5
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
	f.holderPrior = newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, f.holderPrior)
	h := n.next(false, th)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, f.BeginBlock(h, n.hash(h)))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(ctx); f.EndBlock(false) })
	binding, err := f.nativeInitialShardHistoryBinding(ctx)
	require.NoError(t, err, "the shard holds the metachain genesis root: the network-genesis binding succeeds")
	return &initialShardHistoryFixture{f: f, ctx: ctx, source: source, binding: binding,
		previous: oh, tip: th, origin: oh, legacy: lh, roots: [][]byte{originRoot, legacyRoot, genesisRoot},
		local: local, clock: clock, metas: []*block.MetaBlockV3{origin, tip}}, [][]byte{genesisRoot, legacyRoot, originRoot}
}

func claudeR8Classes(err error) map[string]bool {
	var getNode interface{ GetKey() []byte }
	return map[string]bool{
		"nil":                         err == nil,
		"vm.ErrDRWAExecution":         errors.Is(err, vm.ErrDRWAExecution),
		"ErrFinalityImport":           errors.Is(err, ErrFinalityImport),
		"ErrInitialHistoryIncomplete": errors.Is(err, ErrInitialHistoryIncomplete),
		"core.IsGetNodeFromDBError":   err != nil && core.IsGetNodeFromDBError(err),
		"getNodeFromDB in chain (As)": err != nil && errors.As(err, &getNode),
	}
}

func TestQualClaudeR8SeparateMetaAndShardStores(t *testing.T) {
	for _, separate := range []bool{false, true} {
		name := map[bool]string{false: "control-shared-store", true: "separate-stores"}[separate]
		t.Run(name, func(t *testing.T) {
			x, roots := newClaudeR8Fixture(t, separate)
			for i, label := range []string{"meta genesis root", "meta legacy root", "meta origin root"} {
				_, trieErr := x.local.GetTrie(bytes.Clone(roots[i]))
				t.Logf("R8 %s: shard store GetTrie(%s) error = %v", name, label, trieErr)
			}
			require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
			source := &claudeR8Source{initialShardHistoryFixtureSource: x.source, binding: x.binding.clone(), previous: bytes.Clone(x.previous)}
			x.f.args.Source = source

			// The detached history verification the plane runs on a shard.
			historyErr := x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous)
			t.Logf("R8 %s: verifyNativeInitialShardHistoryData error = %v", name, historyErr)
			t.Logf("R8 %s: verifyNativeInitialShardHistoryData classes = %v", name, claudeR8Classes(historyErr))

			// A shard INITIAL-plane operation: the holder-decision plane check.
			x.f.initialShardHistory = nil
			holder := HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/R8/token"),
				Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
				PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}
			planeErr := x.f.VerifyNativeShardInitialPlane(x.ctx, holder)
			t.Logf("R8 %s: VerifyNativeShardInitialPlane error = %v", name, planeErr)
			t.Logf("R8 %s: VerifyNativeShardInitialPlane classes = %v", name, claudeR8Classes(planeErr))

			// The INITIAL active-profile read (D01, supply, D2, C01, position bounds).
			x.f.initialShardHistory = nil
			digest, profileErr := x.f.NativeInitialActiveProfileReader(source)(x.ctx)
			t.Logf("R8 %s: INITIAL active-profile read digest-nonzero=%v error = %v", name, digest != [32]byte{}, profileErr)
			t.Logf("R8 %s: INITIAL active-profile read classes = %v", name, claudeR8Classes(profileErr))

			// M1: a shard checks the metachain genesis root, which it holds,
			// and never opens a post-genesis metachain root. Both stores pass.
			require.NoError(t, historyErr, "%s: the shard history verification needs no metachain state after genesis", name)
			require.NoError(t, planeErr, "%s: the holder plane check", name)
			require.NoError(t, profileErr, "%s: the INITIAL active-profile read", name)
			require.NotEqual(t, [32]byte{}, digest)

			// Deterministic: committed metachain genesis without the admitted
			// minimum is refused on every node, never node-local.
			x.f.args.MetaControlInitial.Minimum.MaxEverTokens++
			x.f.initialShardHistory = nil
			refused := x.f.VerifyNativeShardInitialPlane(x.ctx, holder)
			require.ErrorIs(t, refused, ErrFinalityImport)
			require.NotErrorIs(t, refused, vm.ErrDRWAExecution)
			x.f.args.MetaControlInitial.Minimum.MaxEverTokens--

			// Node-local: this node's store lacks the metachain genesis root
			// that genesis creation wrote into it.
			restore := claudeFaultRoots(x, roots[0])
			x.f.initialShardHistory = nil
			lost := x.f.VerifyNativeShardInitialPlane(x.ctx, holder)
			require.ErrorIs(t, lost, vm.ErrDRWAExecution)
			restore()
		})
	}
}
