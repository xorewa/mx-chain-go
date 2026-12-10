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
	profileRead func(*HeaderTimeContext) ([32]byte, error)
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

// Test-only transport joins the original read-only INITIAL supplier to the
// existing active-profile receiver. It supplies no profile identity itself.
func (s *initialProfileTestHistory) ReadVerifiedActiveProfileDigestAt(ctx *HeaderTimeContext) ([32]byte, error) {
	if s.profileRead == nil {
		return [32]byte{}, ErrFinalityImport
	}
	return s.profileRead(ctx)
}

// Labelled test-only release mechanism registration; it cannot execute a transition.
type initialProfileTestChangeOwner struct{}

func (*initialProfileTestChangeOwner) VerifyTransition(ConvergenceBinding) error {
	return ErrFinalityImport
}
func (o *initialProfileTestChangeOwner) IsInterfaceNil() bool { return o == nil }

func TestR17InitialActiveProfileAuthenticatedData(t *testing.T) {
	qualR57InitialActiveProfileAuthenticatedData(t, nil)
}

func TestQualR57SP264InitialProfileParameterReadback(t *testing.T) {
	// Reuse the existing P1 proposal-shape and duration test specimens.
	// These numbers are not selected operational or measured bounds.
	input := qualR50ProfileInput(t, []byte(`{"params":{"min_timelock":{"TEST":5},"max_governed_action_lifetime":{"TEST":10},"p1_position_bounds":{"max_legs":3,"max_keys":7,"leaf_version":1}}}`))
	qualR57InitialActiveProfileAuthenticatedData(t, &input)
}

func qualR57InitialActiveProfileAuthenticatedData(t *testing.T, selected *ArgsMetaControlInitial) {
	t.Helper()
	n := newSP222Node(t, core.MetachainShardId, false)
	cfg, _ := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	defer db.Close()
	initial := qualDRWADevelopmentMinimumGenesis(t)
	if selected != nil {
		initial.profileDigest = selected.Minimum.ProfileDigest
	}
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
	if selected != nil {
		args.MetaControlInitial.ProfileParams = selected.ProfileParams
	}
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
	// Keep each existing refusal's state assertion local to that call.
	beforeRefusal := func() func() {
		t.Helper()
		root, e := db.RootHash()
		require.NoError(t, e)
		snapshot := append([]byte(nil), root...)
		journal := db.JournalLen()
		return func() {
			t.Helper()
			after, e := db.RootHash()
			require.NoError(t, e)
			require.Equal(t, snapshot, after)
			require.Equal(t, journal, db.JournalLen())
		}
	}
	read := owner.NativeInitialActiveProfileReader(source)
	require.NotNil(t, read)
	unchanged := beforeRefusal()
	require.Nil(t, owner.NativeInitialActiveProfileReader(n.src))
	unchanged()
	unchanged = beforeRefusal()
	require.Nil(t, (*FinalityImport)(nil).NativeInitialActiveProfileReader(source))
	unchanged()
	unchanged = beforeRefusal()
	require.Nil(t, owner.NativeInitialActiveProfileReader(nil))
	unchanged()
	before, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	identityReads = 0
	digest, err := read(ctx)
	require.NoError(t, err)
	require.Equal(t, initial.profileDigest, digest)
	completeIdentityReads := identityReads
	var params *ActiveProfileParams
	checkParams := func() {
		t.Helper()
		minimum, err := params.MinTimelockForActionClass("TEST")
		require.NoError(t, err)
		require.Equal(t, HeaderMilliseconds(5), minimum)
		maximum, err := params.MaxLifetimeForActionClass("TEST")
		require.NoError(t, err)
		require.Equal(t, HeaderMilliseconds(10), maximum)
		bounds, err := params.P1PositionBounds()
		require.NoError(t, err)
		require.Equal(t, config.DRWAP1PositionBounds{MaxLegs: 3, MaxKeys: 7, LeafVersion: core.AutoBalanceEnabled}, bounds)
		// Detached values cannot alter the independently pinned input.
		bounds.MaxKeys = 0
		again, err := params.P1PositionBounds()
		require.NoError(t, err)
		require.Equal(t, 7, again.MaxKeys)
		unchanged := beforeRefusal()
		_, err = params.HolderWriterP2C01Bounds()
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		unchanged()
	}
	if selected != nil {
		source.profileRead = read
		// The same evaluated clock cannot be installed with a different
		// accounts adapter. No receiver may be left installed on refusal.
		unchanged := beforeRefusal()
		require.ErrorIs(t, owner.BindNativeActiveProfileParams(qualClockSource(clock, n.store)), config.ErrDRWAProfileParams)
		require.Nil(t, owner.NativeActiveProfileParams())
		unchanged()
		require.NoError(t, owner.BindNativeActiveProfileParams(qualClockSource(clock, db)))
		params = owner.NativeActiveProfileParams()
		require.NotNil(t, params)
		checkParams()
	}

	refused := func() {
		t.Helper()
		unchanged := beforeRefusal()
		d, e := read(ctx)
		require.ErrorIs(t, e, ErrFinalityImport)
		require.Zero(t, d)
		unchanged()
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
	if params != nil {
		unchanged := beforeRefusal()
		value, err := params.P1PositionBounds()
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Zero(t, value)
		unchanged()
	}
	source.err = nil
	source.historyErr = ErrFinalityImport
	refused()
	if params != nil {
		unchanged := beforeRefusal()
		value, err := params.MinTimelockForActionClass("TEST")
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Zero(t, value)
		unchanged()
	}
	source.historyErr = nil
	source.selectedErr = ErrFinalityImport
	refused()
	if params != nil {
		unchanged := beforeRefusal()
		value, err := params.MaxLifetimeForActionClass("TEST")
		require.ErrorIs(t, err, config.ErrDRWAProfileParams)
		require.Zero(t, value)
		unchanged()
	}
	source.selectedErr = nil
	unchanged = beforeRefusal()
	digest, err = read(nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
	unchanged()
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
	unchanged = beforeRefusal()
	require.Nil(t, owner.NativeInitialActiveProfileReader(source))
	unchanged()
	refused()
	delete(convergenceFamilies, networkReleaseFamily)
	args.MetaControlInitial.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkReleaseClass, SubjectKind: 4}}
	unchanged = beforeRefusal()
	require.Nil(t, owner.NativeInitialActiveProfileReader(source))
	unchanged()
	refused()
	args.MetaControlInitial.Minimum.ActionClasses = nil
	digest, err = read(ctx)
	require.NoError(t, err)
	require.Equal(t, initial.profileDigest, digest)
	if params != nil {
		checkParams()
		// The read-only fixture reports a different profile identity, not
		// an error or missing digest. The configured artifact must refuse.
		source.profileRead = func(observed *HeaderTimeContext) ([32]byte, error) {
			d, e := read(observed)
			require.NoError(t, e)
			require.Equal(t, initial.profileDigest, d)
			d[0] ^= 1
			return d, nil
		}
		unchanged := beforeRefusal()
		value, e := params.P1PositionBounds()
		require.ErrorIs(t, e, config.ErrDRWAProfileParams)
		require.Zero(t, value)
		unchanged()
		source.profileRead = read
		checkParams()

		// The existing clock closes and reopens the same test header during
		// the read. A newly evaluated capability is not the original one.
		// No state changes and the independent data read itself succeeds.
		var reopened *HeaderTimeContext
		source.profileRead = func(observed *HeaderTimeContext) ([32]byte, error) {
			require.Same(t, ctx, observed)
			d, e := read(observed)
			require.NoError(t, e)
			require.Equal(t, initial.profileDigest, d)
			clock.End(observed)
			reopened, e = clock.Begin(h)
			require.NoError(t, e)
			require.NotSame(t, observed, reopened)
			identity, shard := reopened.HeaderIdentity()
			require.Equal(t, n.hash(h), identity)
			require.Equal(t, h.GetShardID(), shard)
			_, _, _, _, e = reopened.ExecutionCoordinates()
			require.NoError(t, e)
			return d, nil
		}
		unchanged = beforeRefusal()
		value, e = params.P1PositionBounds()
		require.ErrorIs(t, e, config.ErrDRWAProfileParams)
		require.Zero(t, value)
		unchanged()
		require.NotNil(t, reopened)
		defer clock.End(reopened)
		source.profileRead = read
		checkParams()
	}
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
