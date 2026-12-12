package drwa

import (
	"bytes"
	"reflect"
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

// Round-31 C1 regression tests for the INITIAL active-profile reader
// (nativeInitialActiveProfile.go). Entry 253: synthetic labelled values only.
// The native minimum data, authenticated trie, selected parent and store are
// real; the history supplier is the existing labelled test supplier.

type qualR31C1MetaProfile struct {
	owner         *FinalityImport
	ctx           *HeaderTimeContext
	clock         *qualUnboundHeaderTime
	source        *initialProfileTestHistory
	read          func(*HeaderTimeContext) ([32]byte, error)
	initial       minimumGenesis
	input         *ArgsMetaControlInitial
	domain        []byte
	domainCalls   int
	domainFailAt  int
	identityCalls int
	identityHook  func(call int)
	domainHook    func()
	genesisRoot   []byte
	db            *state.AccountsDB
	n             *sp222Node
}

// newQualR31C1MetaProfile builds the same metachain INITIAL reader fixture
// as TestR17InitialActiveProfileAuthenticatedData, with counted domain and
// deployment-identity observations so a single observation can change.
func newQualR31C1MetaProfile(t *testing.T) *qualR31C1MetaProfile {
	t.Helper()
	return newQualR31C1MetaProfileWithInput(t, nil)
}

// Optional labelled profile input keeps the same native INITIAL fixture,
// including its actual genesis, capture, readback and protection checks.
func newQualR31C1MetaProfileWithInput(t *testing.T, selected *ArgsMetaControlInitial) *qualR31C1MetaProfile {
	t.Helper()
	x := &qualR31C1MetaProfile{}
	x.n = newSP222Node(t, core.MetachainShardId, false)
	cfg, _ := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	x.db = db
	x.initial = qualDRWADevelopmentMinimumGenesis(t)
	if selected != nil {
		x.initial.profileDigest = selected.Minimum.ProfileDigest
	}
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, (&protectedState{accounts: db}).provisionMinimumGenesis(x.initial)
	}))
	root, err := db.Commit()
	require.NoError(t, err)
	x.genesisRoot = root
	require.NoError(t, db.EnforceDRWANetworkPlaneHead())
	args := x.n.imp.args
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
	x.domain = deployment.Domain()
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
		x.identityCalls++
		if x.identityHook != nil {
			x.identityHook(x.identityCalls)
		}
		return deployment
	}
	x.input = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: x.initial.profileDigest, ReleaseDigest: x.initial.releaseDigest,
		MaxEverTokens: x.initial.maxEverTokens, RegistryProofBytes: x.initial.registryProofBytes,
	}, DomainSource: func() []byte {
		x.domainCalls++
		if x.domainHook != nil {
			x.domainHook()
		}
		if x.domainCalls == x.domainFailAt {
			wrong := bytes.Clone(x.domain)
			wrong[0] ^= 1
			return wrong
		}
		return bytes.Clone(x.domain)
	}, ChainID: chainID}
	if selected != nil {
		x.input.ProfileParams = selected.ProfileParams
	}
	args.MetaControlInitial = x.input
	chain.SetLastExecutionInfo(x.n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: x.n.metaHsh, HeaderNonce: x.n.metaTip.GetNonce(),
			HeaderRound: x.n.metaTip.GetRound(), HeaderEpoch: x.n.metaTip.GetEpoch(), RootHash: root},
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	x.clock = clock
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	x.source = &initialProfileTestHistory{sp222Source: x.n.src, roots: [][]byte{root}}
	args.Source = x.source
	x.owner, err = NewFinalityImport(args)
	require.NoError(t, err)
	h := x.n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, x.owner.BeginBlock(h, x.n.hash(h)))
	x.ctx, err = clock.Begin(h)
	require.NoError(t, err)
	t.Cleanup(func() { clock.End(x.ctx); x.owner.EndBlock(false) })
	x.read = x.owner.NativeInitialActiveProfileReader(x.source)
	require.NotNil(t, x.read)
	return x
}

func (x *qualR31C1MetaProfile) requireRead(t *testing.T) {
	t.Helper()
	digest, err := x.read(x.ctx)
	require.NoError(t, err)
	require.Equal(t, x.initial.profileDigest, digest)
}

func (x *qualR31C1MetaProfile) requireRefused(t *testing.T) {
	t.Helper()
	digest, err := x.read(x.ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, digest)
}

// C1-004 (nativeInitialActiveProfile.go:20-25): each of the eight named
// families is individually required, even when an unrelated family keeps
// the registry size at eight.
func TestQualClaudeR31C1EachNamedConvergenceFamilyRequired(t *testing.T) {
	require.True(t, initialProfileMechanismsAbsent())
	require.Len(t, convergenceFamilies, 8)
	const filler = "qual-claude-r31-c1-unnamed-family"
	for _, name := range []string{
		ConvergenceFamilyBootstrap, ConvergenceFamilySetup, ConvergenceFamilyCEB,
		ConvergenceFamilyContinuation, ConvergenceFamilyRecoveryCEB,
		ConvergenceFamilyRebindFence, ConvergenceFamilyRoot, ConvergenceFamilyRetirement,
	} {
		t.Run(name, func(t *testing.T) {
			family := convergenceFamilies[name]
			require.NotNil(t, family)
			delete(convergenceFamilies, name)
			convergenceFamilies[filler] = family
			defer func() {
				delete(convergenceFamilies, filler)
				convergenceFamilies[name] = family
			}()
			require.Len(t, convergenceFamilies, 8)
			require.False(t, initialProfileMechanismsAbsent())
		})
	}
	require.True(t, initialProfileMechanismsAbsent())
}

// Test-only labelled evidence source value. It is never invoked; it only
// exercises the reader constructor's source identity. Its label type alone
// decides whether the dynamic source type is comparable.
type qualR31C1LabelledSource[T any] struct {
	FinalityEvidenceSource
	label T
}

func (qualR31C1LabelledSource[T]) IsInterfaceNil() bool { return false }

// C1-008 (nativeInitialActiveProfile.go:37): the configured native source
// value offered back to the constructor is accepted when its dynamic type is
// comparable. Changing only the label type to a slice makes the same
// configured-and-offered value non-comparable; it is refused without an
// interface comparison (which would panic).
func TestQualClaudeR31C1ReaderRefusesNonComparableSource(t *testing.T) {
	construct := func(source FinalityEvidenceSource) func(*HeaderTimeContext) ([32]byte, error) {
		owner := &FinalityImport{args: ArgsFinalityImport{MetaControlInitial: &ArgsMetaControlInitial{}, Source: source}}
		require.True(t, owner.initialProfileConstructionAllowed())
		require.Equal(t, reflect.TypeOf(owner.args.Source), reflect.TypeOf(source))
		var read func(*HeaderTimeContext) ([32]byte, error)
		require.NotPanics(t, func() { read = owner.NativeInitialActiveProfileReader(source) })
		return read
	}
	accepted := qualR31C1LabelledSource[string]{label: "original"}
	require.True(t, reflect.TypeOf(accepted).Comparable())
	require.NotNil(t, construct(accepted))

	refused := qualR31C1LabelledSource[[]string]{label: []string{"original"}}
	require.False(t, reflect.TypeOf(refused).Comparable())
	require.Nil(t, construct(refused))
}

// C1-009 (nativeInitialActiveProfile.go:37): another instance of the same
// supplier type, with the same content, is not the original native source.
// C1-012 (nativeInitialActiveProfile.go:50): a provisioned network plane
// GAS class alone invalidates the restricted reader.
func TestQualClaudeR31C1ReaderSourceIdentityAndPlaneClass(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	x.requireRead(t)
	twin := &initialProfileTestHistory{sp222Source: x.source.sp222Source, roots: x.source.roots}
	require.Nil(t, x.owner.NativeInitialActiveProfileReader(twin))
	require.NotNil(t, x.owner.NativeInitialActiveProfileReader(x.source))

	x.input.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkPlaneClass, SubjectKind: 4}}
	require.False(t, x.owner.initialProfileConstructionAllowed())
	require.Nil(t, x.owner.NativeInitialActiveProfileReader(x.source))
	x.requireRefused(t)
	x.input.Minimum.ActionClasses = nil
	x.requireRead(t)
}

// C1-026 (nativeInitialActiveProfile.go:95): a release mechanism that
// appears while the authenticated read is in progress refuses the result.
// The change is made at the first deployment-identity observation, after
// the entry check and before the post-read re-observation.
func TestQualClaudeR31C1ConstructionInvalidatedDuringRead(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	x.requireRead(t)
	family := convergenceFamilies[ConvergenceFamilyRoot]
	defer delete(convergenceFamilies, networkPlaneFamily)
	x.identityCalls = 0
	x.identityHook = func(call int) {
		if call == 1 {
			convergenceFamilies[networkPlaneFamily] = family
		}
	}
	x.requireRefused(t)
	x.identityHook = nil
	delete(convergenceFamilies, networkPlaneFamily)
	x.requireRead(t)

	x.identityCalls = 0
	x.identityHook = func(call int) {
		if call == 1 {
			x.input.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkReleaseClass, SubjectKind: 4}}
		}
	}
	x.requireRefused(t)
	x.identityHook = nil
	x.input.Minimum.ActionClasses = nil
	x.requireRead(t)
}

// C1-029b (nativeInitialActiveProfile.go:100): the domain source is observed
// again after the authenticated read. A domain change on that final
// observation alone refuses; every earlier observation is also required.
func TestQualClaudeR31C1DomainReobservedAfterRead(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	x.domainCalls, x.domainFailAt = 0, 0
	x.requireRead(t)
	complete := x.domainCalls
	require.Positive(t, complete)
	for at := 1; at <= complete; at++ {
		x.domainCalls, x.domainFailAt = 0, at
		x.requireRefused(t)
	}
	x.domainCalls, x.domainFailAt = 0, 0
	x.requireRead(t)
	require.Equal(t, complete, x.domainCalls)
}
