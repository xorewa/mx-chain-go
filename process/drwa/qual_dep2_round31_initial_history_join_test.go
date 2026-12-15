package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/stretchr/testify/require"
)

// The original two native genesis roots can be authenticated locally.
// They still do not establish the selected predecessor or executed release.
// The independent test source only refuses; legacy callbacks cannot replace
// the native shard source.
func TestDep2Round31InitialShardGenesisJoinRefusals(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	root, journal := qualSP224State(t, x.local)
	candidate, err := x.f.nativeInitialCandidate(x.ctx)
	require.NoError(t, err)
	require.Empty(t, candidate.InitialCommitment)
	refusing := &f2InitialHistoryUnavailable{
		FinalityEvidenceSource: x.f.args.Source,
		canonicalErr:           errF2PriorUnavailable,
	}
	originalSource := x.f.args.Source
	x.f.args.Source = refusing
	defer func() { x.f.args.Source = originalSource }()

	t.Run("network genesis configuration unavailable", func(t *testing.T) {
		original := x.f.args.MetaControlInitial
		x.f.args.MetaControlInitial = nil
		defer func() { x.f.args.MetaControlInitial = original }()
		require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), ErrFinalityImport)
		require.Zero(t, refusing.canonicalCalls)
		require.Zero(t, refusing.calls)
	})

	t.Run("local genesis chain unavailable", func(t *testing.T) {
		original := x.f.args.HolderPriorChain
		x.f.args.HolderPriorChain = nil
		defer func() { x.f.args.HolderPriorChain = original }()
		require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), ErrFinalityImport)
		require.Zero(t, refusing.canonicalCalls)
		require.Zero(t, refusing.calls)
	})

	// Both genuine genesis reads now succeed. The absent selected-context
	// and release owners refuse before either legacy history callback.
	require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), ErrFinalityImport)
	require.Zero(t, refusing.canonicalCalls)
	require.Zero(t, refusing.canonicalBinding)
	require.Zero(t, refusing.calls)
	after, afterJournal := qualSP224State(t, x.local)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Test-only selected-state reader wraps the existing native-root data
// fixture, never a successful full-history or canonical proof source.
type dep2MetaHistoryAvailability struct {
	*initialProfileTestHistory
	after func()
	reads int
}

func (s *dep2MetaHistoryAvailability) VerifyNativeInitialSelectedState(b NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	s.reads++
	err := s.initialProfileTestHistory.VerifyNativeInitialSelectedState(b, verify)
	if err == nil && s.after != nil {
		s.after()
	}
	return err
}

func TestDep2Round31InitialMetaHistoryFinalReadAvailability(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, false)
	cfg, _ := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	minimum := qualDRWADevelopmentMinimumGenesis(t)
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: db}).provisionMinimumGenesis(minimum)
	}))
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	args := n.imp.args
	args.Accounts, args.MetaLinkEntries, args.RecipientProofTrieDepth = db, 5, 5
	args.Activation = func(uint32, uint64) error { return nil } // TEST ONLY fixture enablement
	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	genesis := &block.MetaBlock{RootHash: root}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	genesisHash, err := core.CalculateHash(args.Marshaller, args.Hasher, genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(genesisHash)
	chainID := []byte("fixture-chain")
	actual := f2InitialDeploymentFixture(t, args, genesis, chainID)
	deployment := actual
	domain := actual.Domain()
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
		MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes,
	}, DomainSource: func() []byte { return bytes.Clone(domain) }, ChainID: chainID}
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	source := &dep2MetaHistoryAvailability{initialProfileTestHistory: &initialProfileTestHistory{
		sp222Source: n.src, roots: [][]byte{root}, err: ErrFinalityImport, historyErr: ErrFinalityImport}}
	args.Source = source
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, owner.BeginBlock(h, n.hash(h)))
	defer owner.EndBlock(false)
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	defer clock.End(ctx)
	candidate, err := owner.nativeInitialCandidate(ctx)
	require.NoError(t, err)
	candidate, err = owner.bindInitialDeployment(candidate)
	require.NoError(t, err)
	read := owner.NativeInitialMetaHistoryData(source)
	require.NotNil(t, read)
	before, journal := qualSP224State(t, db)
	require.NoError(t, read(candidate), "data read only, not full history")
	require.Equal(t, 1, source.reads)
	source.selectedErr = errF2PriorUnavailable
	require.ErrorIs(t, read(candidate), errF2PriorUnavailable)
	source.selectedErr = nil
	source.after = func() { deployment = nil }
	require.ErrorIs(t, read(candidate), ErrFinalityImport)
	deployment = actual
	source.after = func() { domain = nil }
	require.ErrorIs(t, read(candidate), ErrFinalityImport)
	domain = actual.Domain()
	source.after = nil
	require.NoError(t, read(candidate))
	require.Equal(t, 5, source.reads)
	// The same source still refuses actual canonical/complete history.
	require.ErrorIs(t, owner.verifyNativeInitialPlane(ctx, candidate), ErrFinalityImport)
	after, afterJournal := qualSP224State(t, db)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
