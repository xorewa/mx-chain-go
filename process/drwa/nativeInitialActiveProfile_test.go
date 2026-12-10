package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic independent history supplier for the reader contract.
// It cannot establish actual original executable or canonical history.
// The native minimum data, authenticated trie, selected parent and store
// protection in the test are real.
type initialProfileTestHistory struct {
	*sp222Source
	roots       [][]byte
	err         error
	historyErr  error
	selectedErr error
}

func (s *initialProfileTestHistory) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *initialProfileTestHistory) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}
func (s *initialProfileTestHistory) VerifyNativeInitialCanonicalHistory(NativeInitialPlaneBinding) error {
	return s.err
}
func (s *initialProfileTestHistory) VerifyNativeInitialPlaneHistory(NativeInitialPlaneBinding) error {
	return s.historyErr
}
func (s *initialProfileTestHistory) VerifyNativeInitialSelectedState(_ NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	for i, root := range s.roots {
		if err := verify(root, i == 0); err != nil {
			return err
		}
	}
	return s.selectedErr
}

// Labelled test-only release mechanism registration; it cannot execute a transition.
type initialProfileTestChangeOwner struct{}

func (*initialProfileTestChangeOwner) VerifyTransition(ConvergenceBinding) error {
	return ErrFinalityImport
}
func (o *initialProfileTestChangeOwner) IsInterfaceNil() bool { return o == nil }

func TestR17InitialActiveProfileAuthenticatedData(t *testing.T) {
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
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
		identityReads++
		if identityReads == failIdentityRead {
			return nil
		}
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
	source := &initialProfileTestHistory{sp222Source: n.src, roots: [][]byte{root}}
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
	read := owner.NativeInitialActiveProfileReader(source)
	require.NotNil(t, read)
	require.Nil(t, owner.NativeInitialActiveProfileReader(n.src))
	require.Nil(t, (*FinalityImport)(nil).NativeInitialActiveProfileReader(source))
	require.Nil(t, owner.NativeInitialActiveProfileReader(nil))
	before, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	identityReads = 0
	digest, err := read(ctx)
	require.NoError(t, err)
	require.Equal(t, initial.profileDigest, digest)
	completeIdentityReads := identityReads

	refused := func() {
		t.Helper()
		d, e := read(ctx)
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Zero(t, d)
	}
	// Each independent identity observation must be present, including
	// the observations that bracket the authenticated digest read.
	for at := 1; at <= completeIdentityReads; at++ {
		identityReads, failIdentityRead = 0, at
		refused()
	}
	failIdentityRead = 0
	source.err = ErrFinalityImport
	refused()
	source.err = nil
	source.historyErr = ErrFinalityImport
	refused()
	source.historyErr = nil
	source.selectedErr = ErrFinalityImport
	refused()
	source.selectedErr = nil
	digest, err = read(nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	original := deployment
	deployment = nil
	refused()
	deployment = original
	args.MetaControlInitial.Minimum.ProfileDigest[0] ^= 1
	refused()
	args.MetaControlInitial.Minimum.ProfileDigest[0] ^= 1
	convergenceFamilies[networkReleaseFamily] = &convergenceFamily{}
	host := &ConvergenceHost{args: ArgsConvergenceHost{Owners: map[string]ConvergenceFamilyOwner{}}}
	require.NoError(t, host.SetFamilyOwner(networkReleaseFamily, &initialProfileTestChangeOwner{}))
	require.True(t, host.HasFamilyOwner(networkReleaseFamily))
	require.Nil(t, owner.NativeInitialActiveProfileReader(source))
	refused()
	delete(convergenceFamilies, networkReleaseFamily)
	args.MetaControlInitial.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkReleaseClass, SubjectKind: 4}}
	require.Nil(t, owner.NativeInitialActiveProfileReader(source))
	refused()
	args.MetaControlInitial.Minimum.ActionClasses = nil
	digest, err = read(ctx)
	require.NoError(t, err)
	require.Equal(t, initial.profileDigest, digest)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, db.JournalLen())
}

func TestR17InitialProfileRegistryCondition(t *testing.T) {
	require.True(t, initialProfileMechanismsAbsent())
	family := convergenceFamilies[ConvergenceFamilyRoot]
	delete(convergenceFamilies, ConvergenceFamilyRoot)
	defer func() {
		delete(convergenceFamilies, networkPlaneFamily)
		convergenceFamilies[ConvergenceFamilyRoot] = family
	}()
	require.False(t, initialProfileMechanismsAbsent())
	convergenceFamilies[networkPlaneFamily] = family
	require.False(t, initialProfileMechanismsAbsent())
}

func TestR17InitialProfileNativePlaneRegistrationIsNotRuntime(t *testing.T) {
	var missing *HolderDecisionAdmission
	require.False(t, missing.HasNonInitialPlaneOwner())
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 0}}
	admission := &HolderDecisionAdmission{finality: owner, nativeCurrent: &holderNativeCurrentControl{}}
	require.NoError(t, admission.BindNativeInitialPlane(owner))
	require.False(t, admission.HasNonInitialPlaneOwner())
}
