package processing

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// lanetCovState keeps the factory's state components and replaces the two
// account stores the block processor's DRWA owners use.
type lanetCovState struct {
	factory.StateComponentsHolder
	user, peer state.AccountsAdapter
}

func (s *lanetCovState) AccountsAdapter() state.AccountsAdapter { return s.user }
func (s *lanetCovState) PeerAccounts() state.AccountsAdapter    { return s.peer }

// LanetCovDeploy makes the factory a DRWA deployment for the construction of
// its block processor (Lane T coverage, round 2, item 2): the configuration
// candidate of the S1 installation tests (qualS1OverlayCandidate, called, not
// copied) and the startup limits of this package's installed test nodes
// (qualSP225NodeBudget).
func LanetCovDeploy(t *testing.T, pcf *processComponentsFactory) {
	t.Helper()
	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16,
		Records: records, RetainedBytes: retainedBytes, NewRecordsPerEpoch: newRecordsPerEpoch}}
	// The genesis of this package's installed test nodes, which commits those
	// limits (qualSP225GenesisStore, Lane H's, called), and a real peer store.
	pcf.state = &lanetCovState{StateComponentsHolder: pcf.state, user: qualSP225GenesisStore(t), peer: integrationtests.CreateInMemoryShardAccountsDB()}
	// The settlement owner binds the selected cap to the existing native
	// genesis supplier. This fixture previously omitted the startup copy.
	account, err := pcf.state.AccountsAdapter().GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	capBytes, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@param@maxEverRegulatedTokens"))
	require.NoError(t, err)
	require.Len(t, capBytes, 8)
	pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = binary.BigEndian.Uint64(capBytes)
	require.Positive(t, pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens)
	// This fixture switches the already-created ordinary factory to a
	// deployment only for block-processor construction. The ordinary Create
	// intentionally has not retained the native validation source. Supply
	// the same existing core, crypto, economics and shard providers here,
	// as the real deployment interception factory would have retained them.
	// No transaction, holder authority or route admission is established.
	if pcf.bootstrapComponents.ShardCoordinator().SelfId() != core.MetachainShardId {
		source := &nativeValidation.NativeValidationSource{
			ProtoMarshalizer: pcf.coreData.InternalMarshalizer(), SignMarshalizer: pcf.coreData.TxMarshalizer(),
			Hasher: pcf.coreData.Hasher(), TxSignHasher: pcf.coreData.TxSignHasher(),
			KeyGen: pcf.crypto.TxSignKeyGen(), Signer: pcf.crypto.TxSingleSigner(),
			Converter: pcf.coreData.AddressPubKeyConverter(), VersionChecker: pcf.coreData.TxVersionChecker(),
			Coordinator: pcf.bootstrapComponents.ShardCoordinator(), FeeHandler: pcf.coreData.EconomicsData(),
			VerifiedTransactions: pcf.whiteListerVerifiedTxs, ArgsParser: smartContract.NewArgumentParser(),
			EnableEpochsHandler: pcf.coreData.EnableEpochsHandler(), ChainID: pcf.coreData.ChainID(),
		}
		require.NoError(t, source.CheckCompleteForLeaseAuthentication())
		pcf.drwaNativeValidationSource = source
	}

}

// LanetCovA2019Supernova pins the already selected synthetic deployment to
// the real V3 activation used by its block processor. It is test-only and
// preserves the ordinary factory's installed DRWA import owner.
func LanetCovA2019Supernova(t *testing.T, pcf *processComponentsFactory, epoch uint32, round uint64) {
	t.Helper()
	require.NoError(t, pcf.drwaConfigurationCandidate.CheckEnforcedBlock(epoch, round))
	require.True(t, pcf.coreData.EnableEpochsHandler().IsFlagEnabledInEpoch(common.SupernovaFlag, epoch))
}

// LanetCovA2019Owner checks the owner after NewBlockProcessor installs it.
func LanetCovA2019Owner(t *testing.T, pcf *processComponentsFactory) {
	t.Helper()
	require.NotNil(t, pcf.drwaFinalityImport, "the ordinary V3 factory has its DRWA import owner")
}

// LanetCovIngressReady gives a deployed factory what a metachain registration
// ingress needs, before its block processor is constructed: the authority
// body bounds of an admitted limit set (qualSP238SAuthorityBounds, Lane S's,
// called), the two role names of the registration ingress test node
// (qualSP238IngressNode), the carrier prices added to the node's own gas
// schedule (qualSP279CarrierSchedule, called) and the ingress inputs of Lane
// H's lease world. With activation, the activation inputs of that world too.
func LanetCovIngressReady(t *testing.T, pcf *processComponentsFactory, activation bool) {
	t.Helper()
	qualSP238SAuthorityBounds(pcf)
	limits := &pcf.drwaInitialProgrammeStartup.Limits
	limits.AdmissionRole, limits.IndependentRole = []byte("admission role of the test"), []byte("independent role of the test")
	schedule := make(map[string]map[string]uint64)
	for section, costs := range pcf.gasSchedule.LatestGasSchedule() {
		schedule[section] = costs
	}
	for section, costs := range qualSP279CarrierSchedule() {
		schedule[section] = costs
	}
	pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(schedule)
	pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, installGas: 1000}
	if activation {
		pcf.drwaActivationInputs = &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2, acknowledgeGas: 700}
	}
}

// lanetCovNoStatus is an account store that does every store operation of
// the one it wraps and has no rollback status (no EnforceRollbackFailure).
type lanetCovNoStatus struct{ state.AccountsAdapter }

// lanetCovCore keeps the factory's core components and has no rounds handler.
type lanetCovCore struct{ factory.CoreComponentsHolder }

func (lanetCovCore) EnableRoundsHandler() common.EnableRoundsHandler { return nil }

// LanetCovFault applies one named fault to a deployed factory, before its
// block processor is constructed (one fault per point).
func LanetCovFault(t *testing.T, pcf *processComponentsFactory, fault string) {
	t.Helper()
	switch fault {
	case "registry cap absent":
		pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 0
	case "peer store without rollback status":
		s := pcf.state.(*lanetCovState)
		s.peer = lanetCovNoStatus{s.peer}
	case "classified proposal store lacks native plane-head owner":
		// The classified construction requires both original native DBs.
		// The wrapper is an ordinary account adapter, but not an AccountsDB;
		// it cannot install the classified protection service.
		pcf.drwaConfigurationCandidate = newF2NativeHolderPolicyFactory(t).pcf.drwaConfigurationCandidate
		pcf.state = &r22ProposalWithoutPlaneOwner{StateComponentsHolder: pcf.state}
	case "inverted round exclusion":
		pcf.config.HardforkRoundExclusions = []config.HardforkRoundExclusionConfig{{StartRound: 9, EndRound: 3}}
	case "no rounds handler":
		pcf.coreData = lanetCovCore{pcf.coreData}
	case "registration ingress inputs without the startup record's registration bounds":
		// The inputs of Lane H's lease world (qualSP238HLeaseNew); the startup
		// record has no field, role or member bound and no role names.
		pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, installGas: 1000}
	case "ingress ready":
		LanetCovIngressReady(t, pcf, false)
	case "ingress and activation ready":
		LanetCovIngressReady(t, pcf, true)
	case "activation inputs without totals":
		LanetCovIngressReady(t, pcf, true)
		pcf.drwaActivationInputs.total, pcf.drwaActivationInputs.ordinary, pcf.drwaActivationInputs.protected = 0, 0, 0
	case "record bound over the maximum leaf size":
		LanetCovIngressReady(t, pcf, true)
		pcf.drwaInitialProgrammeStartup.Limits.RecordBytes = int(core.MaxLeafSize) + 1
	case "detached root replica carrier":
		pcf.drwaRootReplicaCarrier = &drwa.RootNativeReplicaCarrier{}
	case "selected emergency shard route without native class":
		pcf.drwaEmergencyRouteSelection = &drwa.EmergencyRouteSelection{}
	case "missing emergency metachain head":
		pcf.drwaEmergencySources = &x64R50MissingEmergencyHead{}
	case "missing emergency shard head":
		pcf.drwaEmergencySources = &x64R50MissingEmergencyHead{}
	case "detached root gas phase":
		LanetCovIngressReady(t, pcf, true)
		pcf.drwaRootGasPhase = &drwa.RootGasPhaseOwner{}
	case "detached root phase outcome":
		LanetCovIngressReady(t, pcf, true)
		pcf.drwaRootPhaseAck = &drwa.RootGasPhaseAckOutcome{}
	default:
		require.FailNow(t, "unknown fault "+fault)
	}
}

// lanetCovChainCore keeps the factory's core components with the chain of the
// test deployment identity (qualA77Identity: "synthetic chain").
type lanetCovChainCore struct {
	factory.CoreComponentsHolder
	chain string
	paths storage.PathManagerHandler
}

// PathHandler is the identity fixture's (an absolute temporary database path).
func (c lanetCovChainCore) PathHandler() storage.PathManagerHandler { return c.paths }

func (c lanetCovChainCore) ChainID() string { return c.chain }

// InternalMarshalizer is the identity's and the stage-A programme's codec
// (qualA77Identity, qualStageARaw: gogo protobuf).
func (c lanetCovChainCore) InternalMarshalizer() marshal.Marshalizer {
	return &marshal.GogoProtoMarshalizer{}
}

// lanetCovEpochBootstrap keeps the factory's bootstrap components and starts
// at the given epoch.
type lanetCovEpochBootstrap struct {
	factory.BootstrapComponentsHolder
	params factory.BootstrapParamsHolder
}

func (b lanetCovEpochBootstrap) EpochBootstrapParams() factory.BootstrapParamsHolder { return b.params }

// LanetCovOriginalStart makes a factory, before its Create, an original DRWA
// genesis start: the identity input and startup record of the SP2-59
// preparation fixture (sp259GenesisPreparationFixture, called) at this
// factory's own database path, the identity's chain and genesis epoch, and
// the stage-A initial programme (qualStageARaw, qualStageALimits, called).
func LanetCovOriginalStart(t *testing.T, pcf *processComponentsFactory) {
	t.Helper()
	g, identity, _ := sp259GenesisPreparationFixture(t)
	pcf.drwaDeploymentIdentity = g.drwaDeploymentIdentity
	pcf.drwaInitialProgrammeStartup = g.drwaInitialProgrammeStartup
	pcf.coreData = lanetCovChainCore{CoreComponentsHolder: pcf.coreData, chain: g.coreData.ChainID(), paths: g.coreData.PathHandler()}
	pcf.config.EpochStartConfig.GenesisEpoch = identity.GenesisEpoch()
	pcf.bootstrapComponents = lanetCovEpochBootstrap{BootstrapComponentsHolder: pcf.bootstrapComponents, params: g.bootstrapComponents.EpochBootstrapParams()}
	limits := qualStageALimits()
	evidence, err := drwa.DecodeInitialProgrammeEvidence(qualStageARaw(t), "synthetic", "pin", limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
	pcf.drwaInitialProgrammes = []drwa.InitialProgrammeEvidence{evidence}
	pcf.drwaInitialProgrammeLimits = limits
}

// LanetCovIdentityAfter reports, after a Create of an original start, whether
// an identity unit exists at the factory's database path, whether the
// factory's identity owner holds one, and whether the original genesis attempt
// was marked started.
func LanetCovIdentityAfter(t *testing.T, pcf *processComponentsFactory) (unitOnDisk, ownerHolds, started bool) {
	t.Helper()
	unitPath, err := drwaIdentityPath(pcf.drwaInitialProgrammeStartup.OriginalDatabasePath)
	require.NoError(t, err)
	_, statErr := os.Lstat(unitPath)
	return statErr == nil, pcf.drwaIdentityOwner.unit != nil, pcf.drwaOriginalGenesisStarted.Load()
}

type r22ProposalWithoutPlaneOwner struct{ factory.StateComponentsHolder }

func (s *r22ProposalWithoutPlaneOwner) AccountsAdapterProposal() state.AccountsAdapter {
	return lanetCovNoStatus{s.StateComponentsHolder.AccountsAdapterProposal()}
}
