package drwa

import (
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

// Record the selected-state observation between the two independent identity
// reads without replacing the R17 component's actual trie verification.
type pre10MetaHistoryTrace struct {
	*initialProfileTestHistory
	observeSelected func(NativeInitialPlaneBinding)
}

func (s *pre10MetaHistoryTrace) VerifyNativeInitialSelectedState(candidate NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	s.observeSelected(candidate)
	return s.initialProfileTestHistory.VerifyNativeInitialSelectedState(candidate, verify)
}

// The R17 component fixture supplies labelled synthetic history roots to the
// unchanged native read-only verifier. The actual genesis inventory and
// committed-state reads are real. No executable history, admission or release
// mechanism is established here.
func TestQualPre10CovMetaHistoryDataReadback(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, false)
	cfg, _ := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	defer db.Close()
	initial := qualDRWADevelopmentMinimumGenesis(t)
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: db}).provisionMinimumGenesis(initial)
	}))
	root, err := db.Commit()
	require.NoError(t, err)
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	args := n.imp.args
	args.Accounts = db
	args.Activation = func(uint32, uint64) error { return nil }
	args.MetaLinkEntries = 5
	args.RecipientProofTrieDepth = 5
	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	genesis := &block.MetaBlock{Nonce: 0, RootHash: root}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	hash, err := core.CalculateHash(args.Marshaller, args.Hasher, genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(hash)
	chainID := []byte("fixture-chain")
	deployment := f2InitialDeploymentFixture(t, args, genesis, chainID)
	identityReads, failIdentityRead := 0, 0
	type observation struct {
		kind                             string
		identity                         *DeploymentIdentity
		raw, domain, genesisHash, header []byte
		epoch                            uint32
		selected                         NativeInitialPlaneBinding
	}
	identityObservation := func(identity *DeploymentIdentity) observation {
		return observation{kind: "deployment", identity: identity, raw: identity.Raw(), domain: identity.Domain(),
			genesisHash: identity.GenesisHash(), header: identity.Header(), epoch: identity.GenesisEpoch()}
	}
	expectedIdentity := identityObservation(deployment)
	var observations []observation
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
		identityReads++
		if identityReads == failIdentityRead {
			observations = append(observations, identityObservation(nil))
			return nil
		}
		observations = append(observations, identityObservation(deployment))
		return deployment
	}
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: initial.profileDigest, ReleaseDigest: initial.releaseDigest,
		MaxEverTokens: initial.maxEverTokens, RegistryProofBytes: initial.registryProofBytes,
	}, DomainSource: deployment.Domain, ChainID: chainID}
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	source := &pre10MetaHistoryTrace{
		initialProfileTestHistory: &initialProfileTestHistory{sp222Source: n.src, roots: [][]byte{root}},
		observeSelected: func(binding NativeInitialPlaneBinding) {
			observations = append(observations, observation{kind: "selected state", selected: binding.clone()})
		},
	}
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
	read := owner.NativeInitialMetaHistoryData(source)
	require.NotNil(t, read)
	before, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	check := func() {
		t.Helper()
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, before, after)
		require.Equal(t, journal, db.JournalLen())
	}
	expectedSelected := observation{kind: "selected state", selected: candidate.clone()}
	expectedComplete := []observation{expectedIdentity, expectedSelected, expectedIdentity}
	require.Equal(t, candidate.Domain, expectedIdentity.domain)
	require.Equal(t, candidate.GenesisHash, expectedIdentity.genesisHash)
	require.Equal(t, hash, expectedIdentity.genesisHash)
	require.Equal(t, genesis.GetEpoch(), expectedIdentity.epoch)
	identityReads = 0
	observations = nil
	require.NoError(t, read(candidate))
	check()
	completeReads := identityReads
	require.Positive(t, completeReads)
	require.Equal(t, 2, completeReads)
	require.Equal(t, expectedComplete, observations)
	// A formerly available deployment identity becomes unavailable on the
	// final independent observation. The unchanged root is not a substitute.
	identityReads, failIdentityRead = 0, completeReads
	observations = nil
	require.ErrorIs(t, read(candidate), ErrFinalityImport)
	require.Equal(t, completeReads, identityReads)
	require.Equal(t, []observation{expectedIdentity, expectedSelected, identityObservation(nil)}, observations)
	check()
	failIdentityRead = 0
	source.selectedErr = ErrFinalityImport
	observations = nil
	require.ErrorIs(t, read(candidate), ErrFinalityImport)
	require.Equal(t, []observation{expectedIdentity, expectedSelected}, observations)
	check()
	source.selectedErr = nil
	observations = nil
	require.NoError(t, read(candidate))
	require.Equal(t, expectedComplete, observations)
	check()
}
