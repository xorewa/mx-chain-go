package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Round-31 C1 regression tests for the detached shard INITIAL history DATA
// verifier (nativeInitialShardHistory.go). Entry 253: synthetic native
// history bytes only. Account roots, hashes, the local execution owner and
// trie traversal are real. The source supplies no finality, certifies no
// original execution and admits no operation.

var errQualR31C1Unavailable = errors.New("qual-claude-r31-c1 retained record unavailable")

// qualR31C1ShardSource is a labelled retained-meta reader that records each
// request. An optional replacement models an ordinary retention reader that
// returns other bytes or an error for a given request.
type qualR31C1ShardSource struct {
	*sp222Source
	raw       map[string][]byte
	requests  [][]byte
	counts    map[string]int
	replace   func(hash []byte, count int) (raw []byte, handled bool, err error)
	afterRead func(hash []byte)
}

func (s *qualR31C1ShardSource) RetainedMetaHeader(hash []byte) ([]byte, error) {
	s.requests = append(s.requests, bytes.Clone(hash))
	s.counts[string(hash)]++
	var raw []byte
	var err error
	handled := false
	if s.replace != nil {
		raw, handled, err = s.replace(hash, s.counts[string(hash)])
	}
	if !handled {
		stored, ok := s.raw[string(hash)]
		if ok {
			raw = bytes.Clone(stored)
		} else {
			err = errQualR31C1Unavailable
		}
	}
	if s.afterRead != nil {
		s.afterRead(hash)
	}
	return raw, err
}

func (s *qualR31C1ShardSource) IsInterfaceNil() bool { return s == nil }

func (s *qualR31C1ShardSource) reset() {
	s.requests, s.counts, s.replace, s.afterRead = nil, map[string]int{}, nil, nil
}

type qualR31C1Shard struct {
	f                                   *FinalityImport
	ctx                                 *HeaderTimeContext
	source                              *qualR31C1ShardSource
	binding                             NativeInitialPlaneBinding
	previous, tip, origin, legacy, gh   []byte
	genesis, legacyHeader               *block.MetaBlock
	originHeader, tipHeader             *block.MetaBlockV3
	genesisRoot, legacyRoot, originRoot []byte
	meta, local                         *state.AccountsDB
	chainID                             []byte
	args                                ArgsFinalityImport
}

// newQualR31C1Shard is the same construction as newInitialShardHistoryFixture
// with an explicit choice of the executing block's metachain references and
// an exposed metachain state owner for further committed roots.
func newQualR31C1Shard(t *testing.T, refs func(th, oh, lh []byte) ([][]byte, []byte)) *qualR31C1Shard {
	t.Helper()
	if refs == nil {
		return newQualR31C1ShardWith(t, nil)
	}
	return newQualR31C1ShardWith(t, func(x *qualR31C1Shard) ([][]byte, []byte) { return refs(x.tip, x.origin, x.legacy) })
}

// newQualR31C1ShardWith lets the reference choice retain further native
// metachain headers on the fixture before the executing block is built.
func newQualR31C1ShardWith(t *testing.T, refs func(x *qualR31C1Shard) ([][]byte, []byte)) *qualR31C1Shard {
	t.Helper()
	const shard = uint32(1)
	x := &qualR31C1Shard{chainID: []byte("unit-chain")}
	cfg, backing := qualContainmentArgs(t)
	meta, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	x.meta = meta
	boundary, err := NewRollbackContainment(meta)
	require.NoError(t, err)
	minimum := qualDRWADevelopmentMinimumGenesis(t)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: meta}).provisionMinimumGenesis(minimum)
	}))
	x.genesisRoot, err = meta.Commit()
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
	x.legacyRoot = update(meta, "legacy")
	x.originRoot = update(meta, "origin")
	localCfg, _ := qualContainmentArgs(t, backing)
	local, err := state.NewAccountsDB(localCfg)
	require.NoError(t, err)
	x.local = local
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
	x.genesis = &block.MetaBlock{Nonce: 0, Round: 1, ChainID: x.chainID, RootHash: x.genesisRoot, RandSeed: []byte("g")}
	deployment := f2InitialDeploymentFixture(t, args, x.genesis, x.chainID)
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	args.HolderPriorDomain = deployment.Domain
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
		MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes,
	}, DomainSource: deployment.Domain, ChainID: x.chainID}

	x.source = &qualR31C1ShardSource{sp222Source: n.src, raw: map[string][]byte{}, counts: map[string]int{}}
	args.Source = x.source
	x.args = args
	x.gh = x.retain(t, x.genesis)
	x.legacyHeader = &block.MetaBlock{Nonce: 1, Round: 2, ChainID: x.chainID, RootHash: x.legacyRoot,
		PrevHash: x.gh, PrevRandSeed: x.genesis.RandSeed, RandSeed: []byte("l")}
	x.legacy = x.retain(t, x.legacyHeader)
	x.originHeader = &block.MetaBlockV3{Nonce: 2, Round: 3, ChainID: x.chainID,
		PrevHash: x.legacy, PrevRandSeed: x.legacyHeader.RandSeed, RandSeed: []byte("o"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: qualR31C1Result(x.legacyHeader, x.legacy, x.legacyRoot).ExecutionResult}}
	x.origin = x.retain(t, x.originHeader)
	executed := qualR31C1Result(x.originHeader, x.origin, x.originRoot)
	x.tipHeader = &block.MetaBlockV3{Nonce: 3, Round: 4, ChainID: x.chainID,
		PrevHash: x.origin, PrevRandSeed: x.originHeader.RandSeed, RandSeed: []byte("t"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: executed.ExecutionResult},
		ExecutionResults:    []*block.MetaExecutionResult{executed}}
	x.tip = x.retain(t, x.tipHeader)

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
	x.args = args
	x.f, err = NewFinalityImport(args)
	require.NoError(t, err)
	x.f.holderPrior = newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, x.f.holderPrior)
	var metaRefs [][]byte
	x.previous = x.tip
	if refs != nil {
		metaRefs, x.previous = refs(x)
	}
	h := n.next(false, metaRefs...)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, x.f.BeginBlock(h, n.hash(h)))
	x.ctx, err = clock.Begin(h)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(x.ctx); x.f.EndBlock(false) })
	x.binding, err = x.f.nativeInitialShardHistoryBinding(x.ctx)
	require.NoError(t, err)
	return x
}

// extendMeta retains n further synthetic V3 metachain headers above the
// native tip. Each names the tip's executed result as its last execution and
// carries no new result, so the anchor (origin) and committed roots are
// unchanged. It returns their hashes in chain order.
func (x *qualR31C1Shard) extendMeta(t *testing.T, n int) [][]byte {
	t.Helper()
	var parent data.HeaderHandler = x.tipHeader
	parentHash := x.tip
	hashes := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		next := &block.MetaBlockV3{Nonce: parent.GetNonce() + 1, Round: parent.GetRound() + 1, ChainID: x.chainID,
			PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(), RandSeed: []byte(fmt.Sprintf("qual-r31-ext-%d", i)),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: qualR31C1Result(x.originHeader, x.origin, x.originRoot).ExecutionResult}}
		parentHash = x.retain(t, next)
		parent = next
		hashes = append(hashes, parentHash)
	}
	return hashes
}

func qualR31C1Result(h data.HeaderHandler, hash, root []byte) *block.MetaExecutionResult {
	return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: hash, HeaderNonce: h.GetNonce(), HeaderEpoch: h.GetEpoch(), HeaderRound: h.GetRound(), RootHash: root,
	}}}
}

func (x *qualR31C1Shard) retain(t *testing.T, h data.HeaderHandler) []byte {
	t.Helper()
	raw, err := x.args.Marshaller.Marshal(h)
	require.NoError(t, err)
	return x.retainRaw(raw)
}

func (x *qualR31C1Shard) retainRaw(raw []byte) []byte {
	hash := x.args.Hasher.Compute(string(raw))
	x.source.raw[string(hash)] = bytes.Clone(raw)
	return hash
}

// cloneTip returns an independent copy of the native tip for a variant.
func (x *qualR31C1Shard) cloneTip(t *testing.T) *block.MetaBlockV3 {
	t.Helper()
	raw, err := x.args.Marshaller.Marshal(x.tipHeader)
	require.NoError(t, err)
	tip := &block.MetaBlockV3{}
	require.NoError(t, x.args.Marshaller.Unmarshal(tip, raw))
	return tip
}

// committedMetaRoot commits a further metachain state derived from base on
// the same native trie storage the local prior reader opens.
func (x *qualR31C1Shard) committedMetaRoot(t *testing.T, base []byte, edit func(state.UserAccountHandler)) []byte {
	t.Helper()
	require.NoError(t, x.meta.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
	a, err := x.meta.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	edit(a.(state.UserAccountHandler))
	require.NoError(t, x.meta.SaveAccount(a))
	root, err := x.meta.Commit()
	require.NoError(t, err)
	require.NotEqual(t, base, root)
	return root
}

// metaChain retains a complete synthetic native chain over the accepted
// genesis using the given committed roots and returns the tip hash.
func (x *qualR31C1Shard) metaChain(t *testing.T, chainID, legacyRoot, originRoot []byte, tipChange func(*block.MetaBlockV3)) []byte {
	t.Helper()
	legacy := &block.MetaBlock{Nonce: 1, Round: 2, ChainID: chainID, RootHash: legacyRoot,
		PrevHash: x.gh, PrevRandSeed: x.genesis.RandSeed, RandSeed: []byte("l")}
	lh := x.retain(t, legacy)
	origin := &block.MetaBlockV3{Nonce: 2, Round: 3, ChainID: chainID,
		PrevHash: lh, PrevRandSeed: legacy.RandSeed, RandSeed: []byte("o"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: qualR31C1Result(legacy, lh, legacyRoot).ExecutionResult}}
	oh := x.retain(t, origin)
	executed := qualR31C1Result(origin, oh, originRoot)
	tip := &block.MetaBlockV3{Nonce: 3, Round: 4, ChainID: chainID,
		PrevHash: oh, PrevRandSeed: origin.RandSeed, RandSeed: []byte("t"),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: executed.ExecutionResult},
		ExecutionResults:    []*block.MetaExecutionResult{executed}}
	if tipChange != nil {
		tipChange(tip)
	}
	return x.retain(t, tip)
}

func (x *qualR31C1Shard) verify(predecessor []byte) error {
	return x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, predecessor)
}

func (x *qualR31C1Shard) requireUnchangedLocal(t *testing.T, root []byte, journal int) {
	t.Helper()
	after, err := x.local.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, x.local.JournalLen())
}
