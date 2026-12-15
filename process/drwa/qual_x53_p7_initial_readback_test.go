package drwa

import (
	"bytes"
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
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// x53P7InitialSource is the ADMITted entry-254 SYNTHETIC selected-history
// supplier. It verifies the constructed local path and derives the selected
// metachain predecessor from the evaluated header's retained reference. It
// supplies no authentic finality, transaction or positive admission.
type x53P7InitialSource struct {
	*qualR31C1ShardSource
	owner       *FinalityImport
	header      *HeaderTimeContext
	expected    NativeInitialPlaneBinding
	chain       holderPriorChain
	localRaw    map[string][]byte
	localHashes [][]byte
	localRoots  [][]byte
	metaHashes  [][]byte
}

func (s *x53P7InitialSource) IsInterfaceNil() bool { return s == nil }
func (*x53P7InitialSource) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (*x53P7InitialSource) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

func (s *x53P7InitialSource) selected(b NativeInitialPlaneBinding) bool {
	return s != nil && s.owner != nil && s.header != nil && len(s.localHashes) == 20 && len(s.localRoots) == 20 && s.expected.equal(b) &&
		bytes.Equal(b.Predecessor, s.localHashes[len(s.localHashes)-1]) &&
		bytes.Equal(b.Root, s.localRoots[len(s.localRoots)-1])
}

func (s *x53P7InitialSource) verifyLocalPath(b NativeInitialPlaneBinding) error {
	if !s.selected(b) || s.chain == nil || s.owner.args.MetaControlInitial == nil ||
		len(s.localHashes) != 20 || len(s.localRoots) != 20 {
		return ErrFinalityImport
	}
	for nonce, hash := range s.localHashes {
		raw := s.localRaw[string(hash)]
		if len(raw) == 0 || !bytes.Equal(s.owner.args.Hasher.Compute(string(raw)), hash) {
			return ErrFinalityImport
		}
		if nonce == 0 {
			genesis := &block.Header{}
			if s.owner.args.Marshaller.Unmarshal(genesis, raw) != nil || genesis.Nonce != 0 ||
				genesis.ShardID != b.Shard || !bytes.Equal(genesis.RootHash, s.localRoots[0]) {
				return ErrFinalityImport
			}
			continue
		}
		current := &block.HeaderV3{}
		if s.owner.args.Marshaller.Unmarshal(current, raw) != nil || current.Nonce != uint64(nonce) ||
			current.ShardID != b.Shard || !bytes.Equal(current.ChainID, s.owner.args.MetaControlInitial.ChainID) ||
			!bytes.Equal(current.PrevHash, s.localHashes[nonce-1]) ||
			current.LastExecutionResult == nil || current.LastExecutionResult.ExecutionResult == nil ||
			!bytes.Equal(current.LastExecutionResult.ExecutionResult.HeaderHash, s.localHashes[nonce-1]) ||
			!bytes.Equal(current.LastExecutionResult.ExecutionResult.RootHash, s.localRoots[nonce-1]) {
			return ErrFinalityImport
		}
	}
	prior, hash, root := s.chain.GetLastExecutedBlockHeaderAndInfo()
	if prior == nil || prior.GetNonce() != 19 || !bytes.Equal(hash, b.Predecessor) || !bytes.Equal(root, b.Root) {
		return ErrFinalityImport
	}
	return nil
}

func (s *x53P7InitialSource) verifyMetaPath(b NativeInitialPlaneBinding) error {
	if !s.selected(b) || len(s.metaHashes) != 4 || !bytes.Equal(s.metaHashes[0], b.GenesisHash) {
		return ErrFinalityImport
	}
	for nonce, hash := range s.metaHashes {
		raw := s.raw[string(hash)]
		if len(raw) == 0 || !bytes.Equal(s.owner.args.Hasher.Compute(string(raw)), hash) {
			return ErrFinalityImport
		}
		if nonce == 0 {
			genesis := &block.MetaBlock{}
			if s.owner.args.Marshaller.Unmarshal(genesis, raw) != nil || genesis.Nonce != 0 ||
				!bytes.Equal(genesis.RootHash, b.GenesisRoot) {
				return ErrFinalityImport
			}
			continue
		}
		if nonce == 1 {
			legacy := &block.MetaBlock{}
			if s.owner.args.Marshaller.Unmarshal(legacy, raw) != nil || legacy.Nonce != 1 ||
				!bytes.Equal(legacy.PrevHash, s.metaHashes[0]) {
				return ErrFinalityImport
			}
			continue
		}
		v3 := &block.MetaBlockV3{}
		if s.owner.args.Marshaller.Unmarshal(v3, raw) != nil || v3.Nonce != uint64(nonce) ||
			!bytes.Equal(v3.PrevHash, s.metaHashes[nonce-1]) {
			return ErrFinalityImport
		}
	}
	return nil
}

func (s *x53P7InitialSource) VerifyNativeInitialCanonicalHistory(b NativeInitialPlaneBinding) error {
	if err := s.verifyLocalPath(b); err != nil {
		return err
	}
	return s.verifyMetaPath(b)
}

func (s *x53P7InitialSource) NativeSelectedMetaPredecessor(b NativeInitialPlaneBinding) ([]byte, error) {
	if !s.selected(b) {
		return nil, ErrFinalityImport
	}
	hash, raw, _, err := s.owner.ExecutingBlock()
	if err != nil || !bytes.Equal(hash, b.Executing) {
		return nil, ErrFinalityImport
	}
	evaluated := &block.HeaderV3{}
	if s.owner.args.Marshaller.Unmarshal(evaluated, raw) != nil || len(evaluated.MetaBlockHashes) != 1 ||
		!bytes.Equal(evaluated.MetaBlockHashes[0], s.metaHashes[3]) {
		return nil, ErrFinalityImport
	}
	tipRaw, err := s.RetainedMetaHeader(evaluated.MetaBlockHashes[0])
	if err != nil {
		return nil, err
	}
	tip := &block.MetaBlockV3{}
	if s.owner.args.Marshaller.Unmarshal(tip, tipRaw) != nil || !bytes.Equal(tip.PrevHash, s.metaHashes[2]) {
		return nil, ErrFinalityImport
	}
	return bytes.Clone(tip.PrevHash), nil
}

func (s *x53P7InitialSource) VerifyNativeInitialPlaneHistory(b NativeInitialPlaneBinding) error {
	return s.VerifyNativeInitialCanonicalHistory(b)
}

// The labelled synthetic source supplies the separate release-continuity
// observation required by the joined shard verifier. It checks the actual
// selected local chain and executing result; it is not a production release.
func (s *x53P7InitialSource) VerifyNativeInitialExecutedRelease(b NativeInitialPlaneBinding) error {
	if s == nil || s.verifyLocalPath(b) != nil || s.verifyMetaPath(b) != nil {
		return ErrFinalityImport
	}
	hash, raw, _, err := s.owner.ExecutingBlock()
	if err != nil || !bytes.Equal(hash, b.Executing) {
		return ErrFinalityImport
	}
	executing := &block.HeaderV3{}
	if s.owner.args.Marshaller.Unmarshal(executing, raw) != nil || executing.LastExecutionResult == nil ||
		executing.LastExecutionResult.ExecutionResult == nil ||
		!bytes.Equal(executing.LastExecutionResult.ExecutionResult.HeaderHash, b.Predecessor) ||
		!bytes.Equal(executing.LastExecutionResult.ExecutionResult.RootHash, b.Root) {
		return ErrFinalityImport
	}
	return nil
}

func (*x53P7InitialSource) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	return ErrFinalityImport // shard applicability must use the selected local path
}

func (s *x53P7InitialSource) VerifyNativeInitialOwnShardApplicability(h *HeaderTimeContext, b NativeInitialPlaneBinding,
	verify func([]byte, bool) error) error {
	if h != s.header || verify == nil || s.verifyLocalPath(b) != nil {
		return ErrFinalityImport
	}
	for nonce, root := range s.localRoots {
		if err := verify(bytes.Clone(root), nonce == 0); err != nil {
			return err
		}
	}
	return nil
}

type x53P7InitialFixture struct {
	owner   *FinalityImport
	source  *x53P7InitialSource
	header  *HeaderTimeContext
	binding NativeInitialPlaneBinding
	minimum minimumGenesis
}

func x53P7LocalResult(previous data.HeaderHandler, hash, root []byte) *block.ExecutionResultInfo {
	return &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{
		HeaderHash: bytes.Clone(hash), HeaderNonce: previous.GetNonce(),
		HeaderRound: previous.GetRound(), HeaderEpoch: previous.GetEpoch(), RootHash: bytes.Clone(root),
	}}
}

// x53P7NewInitialFixture reuses the joined shard's committed native root and
// backing, then re-evaluates the ADMITted hash-linked header on that same
// shard/token. The independent source is deliberately test-only.
func x53P7NewInitialFixture(t *testing.T, shard *sp238SSetupShard, token []byte) *x53P7InitialFixture {
	t.Helper()
	require.NotNil(t, shard)
	require.Equal(t, []byte{1}, shard.node.value(shardMemberKey(token)))
	local, ok := shard.node.store.AccountsAdapter.(*state.AccountsDB)
	require.True(t, ok)
	parentRoot, err := local.RootHash()
	require.NoError(t, err)
	require.NoError(t, local.EnforceDRWANetworkPlaneHead())
	backing := shard.node.store.backing
	require.NotNil(t, backing)
	chainID := []byte("T42-fixture")
	minimum := qualDRWADevelopmentMinimumGenesis(t) // X65 R1/R2 ADMIT, SYNTHETIC only
	cfg, _ := qualContainmentArgs(t, backing)
	meta, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = meta.Close() })
	boundary, err := NewRollbackContainment(meta)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: meta}).provisionMinimumGenesis(minimum)
	}))
	genesisRoot, err := meta.Commit()
	require.NoError(t, err)
	update := func(value string) []byte {
		account, e := meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, e)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("synthetic-p7-meta-history"), []byte(value)))
		require.NoError(t, meta.SaveAccount(account))
		root, e := meta.Commit()
		require.NoError(t, e)
		return root
	}
	legacyRoot, originRoot := update("legacy"), update("origin")
	localGenesisRoot := bytes.Clone(shard.genesisRoot)
	require.Len(t, localGenesisRoot, cfg.Hasher.Size())

	n := newSP222Node(t, shard.shard, true)
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = local, cfg.Marshaller, cfg.Hasher
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.Validator, err = nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: cfg.Hasher, Marshalizer: cfg.Marshaller, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	args.Integrity, err = headerCheck.NewHeaderIntegrityVerifier(chainID, &testscommon.HeaderVersionHandlerStub{})
	require.NoError(t, err)
	metaGenesis := &block.MetaBlock{Nonce: 0, Round: 1, ChainID: chainID, RootHash: genesisRoot}
	deployment := f2InitialDeploymentFixture(t, args, metaGenesis, chainID)
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	args.HolderPriorDomain = deployment.Domain
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
		MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes,
	}, DomainSource: deployment.Domain, ChainID: chainID}
	source := &x53P7InitialSource{qualR31C1ShardSource: &qualR31C1ShardSource{
		sp222Source: n.src, raw: map[string][]byte{}, counts: map[string]int{},
	}, localRaw: map[string][]byte{}}
	args.Source = source
	retainMeta := func(h data.HeaderHandler) []byte {
		raw, e := cfg.Marshaller.Marshal(h)
		require.NoError(t, e)
		hash := cfg.Hasher.Compute(string(raw))
		source.raw[string(hash)] = bytes.Clone(raw)
		source.metaHashes = append(source.metaHashes, bytes.Clone(hash))
		return hash
	}
	gh := retainMeta(metaGenesis)
	legacy := &block.MetaBlock{Nonce: 1, Round: 2, ChainID: chainID, RootHash: legacyRoot, PrevHash: gh}
	lh := retainMeta(legacy)
	origin := &block.MetaBlockV3{Nonce: 2, Round: 3, ChainID: chainID, PrevHash: lh,
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: qualR31C1Result(legacy, lh, legacyRoot).ExecutionResult}}
	oh := retainMeta(origin)
	executed := qualR31C1Result(origin, oh, originRoot)
	tip := &block.MetaBlockV3{Nonce: 3, Round: 4, ChainID: chainID, PrevHash: oh,
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: executed.ExecutionResult},
		ExecutionResults:    []*block.MetaExecutionResult{executed}}
	th := retainMeta(tip)
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	localHead := &block.Header{Nonce: 0, Round: 10, Epoch: 0, ShardID: shard.shard, ChainID: chainID, RootHash: localGenesisRoot}
	require.NoError(t, chain.SetGenesisHeader(localHead))
	retainLocal := func(h data.HeaderHandler, root []byte) []byte {
		raw, e := cfg.Marshaller.Marshal(h)
		require.NoError(t, e)
		hash := cfg.Hasher.Compute(string(raw))
		source.localRaw[string(hash)] = bytes.Clone(raw)
		source.localHashes = append(source.localHashes, bytes.Clone(hash))
		source.localRoots = append(source.localRoots, bytes.Clone(root))
		return hash
	}
	parentHash := retainLocal(localHead, localGenesisRoot)
	chain.SetGenesisHeaderHash(parentHash)
	var parent *block.HeaderV3
	var prior data.HeaderHandler = localHead
	priorRoot := localGenesisRoot
	for nonce := uint64(1); nonce <= 19; nonce++ {
		root := localGenesisRoot
		if nonce == 19 {
			root = parentRoot
		}
		parent = &block.HeaderV3{Nonce: nonce, Round: nonce + 10, Epoch: 10, ShardID: shard.shard,
			ChainID: chainID, PrevHash: bytes.Clone(parentHash),
			LastExecutionResult: x53P7LocalResult(prior, parentHash, priorRoot)}
		parentHash = retainLocal(parent, root)
		prior, priorRoot = parent, root
	}
	chain.SetLastExecutionInfo(parent, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: parentHash, HeaderNonce: parent.Nonce, HeaderRound: parent.Round,
		HeaderEpoch: parent.Epoch, RootHash: parentRoot,
	}})
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	evaluated := qualT42Header(shard.shard, 1).(*block.HeaderV3)
	evaluated.PrevHash = bytes.Clone(parentHash)
	evaluated.LastExecutionResult = x53P7LocalResult(parent, parentHash, parentRoot)
	evaluated.MetaBlockHashes = [][]byte{th}
	// This positive synthetic readback completes the whole four-record native
	// walk in one invocation. Include the executing bytes, the selected
	// predecessor/reference reads, and the exact ancestry reads; the separate
	// aggregate-boundary test retains its one-byte-under-total refusal.
	evaluatedRaw, err := cfg.Marshaller.Marshal(evaluated)
	require.NoError(t, err)
	args.RecipientEvidenceBytes = len(evaluatedRaw) + 1
	for _, hash := range [][]byte{oh, th, th, oh, lh, gh} {
		args.RecipientEvidenceBytes += len(hash) + len(source.raw[string(hash)])
	}
	evaluatedHash, err := core.CalculateHash(cfg.Marshaller, cfg.Hasher, evaluated)
	require.NoError(t, err)
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	owner.holderPrior = newNativeExecutionPriorReader(args, chain, flags)
	require.NotNil(t, owner.holderPrior)
	source.owner, source.chain = owner, chain
	require.NoError(t, owner.BeginBlock(evaluated, evaluatedHash))
	t.Cleanup(func() { owner.EndBlock(false) })
	hook, _ := qualT42Hook(t, shard.node.store, shard.shard, true)
	install, end, err := hook.BeginDRWAHeaderEvaluation()
	require.NoError(t, err)
	t.Cleanup(end)
	require.NoError(t, install(evaluated))
	header, err := hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	source.header = header
	source.expected, err = owner.nativeInitialShardHistoryBinding(header)
	require.NoError(t, err)
	require.Equal(t, evaluatedHash, source.expected.Executing)
	require.Equal(t, parentRoot, source.expected.Root)
	return &x53P7InitialFixture{owner: owner, source: source, header: header, binding: source.expected.clone(), minimum: minimum}
}

func x53P7VerifyInitialReadback(t *testing.T, shard *sp238SSetupShard, token []byte) {
	t.Helper()
	x := x53P7NewInitialFixture(t, shard, token)
	holder := HolderAppliedPlaneBinding{Token: bytes.Clone(token), Shard: x.binding.Shard,
		Predecessor: bytes.Clone(x.binding.Predecessor), PredecessorRoot: bytes.Clone(x.binding.Root),
		NetworkDomain: bytes.Clone(x.binding.Domain)}
	require.Equal(t, []byte{1}, shard.node.value(shardMemberKey(token)))
	require.NoError(t, x.owner.VerifyNativeShardInitialPlane(x.header, holder))
	read := x.owner.NativeInitialActiveProfileReader(x.source)
	require.NotNil(t, read)
	digest, err := read(x.header)
	require.NoError(t, err)
	require.Equal(t, x.minimum.profileDigest, digest)

	// The authentic gate remains independent of this labelled source.
	require.Nil(t, x.owner.NativeInitialActiveProfileReader(x.source.sp222Source))
	x.owner.args.Source = x.source.sp222Source
	require.ErrorIs(t, x.owner.VerifyNativeShardInitialPlane(x.header, holder), ErrFinalityImport)
	x.owner.args.Source = x.source
	missing := x.source.metaHashes[0]
	raw := x.source.raw[string(missing)]
	delete(x.source.raw, string(missing))
	digest, err = read(x.header)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	x.source.raw[string(missing)] = raw
	wrong := holder
	wrong.Shard++
	require.ErrorIs(t, x.owner.VerifyNativeShardInitialPlane(x.header, wrong), ErrFinalityImport)
	digest, err = read(x.header)
	require.NoError(t, err)
	require.Equal(t, x.minimum.profileDigest, digest)
}
