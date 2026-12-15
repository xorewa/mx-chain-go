package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// SP2-37 through the node's own construction: the lifecycle seal owner of an
// execution shard on a DRWA deployment is in the processing built-in
// container, behind the real blockchain hook, and is the seal check of the
// destination of protected admin legs; the metachain node of such a
// deployment has the replication owner, installed as the owner of the setup
// family on its convergence host. Every record and binding is framed here
// with the node's own marshaller, independently of the product's codec.

const (
	qualSP237LifecyclePrefix = core.ProtectedKeyPrefix + "DRWA@lifecycle@"
	qualSP237PointerPrefix   = core.ProtectedKeyPrefix + "DRWA@currentCEB@"
	qualSP226BodyPrefix      = core.ProtectedKeyPrefix + "DRWA@CEB@"
	qualSP226MaterialPrefix  = core.ProtectedKeyPrefix + "DRWA@dependency@"
	qualSP237AckPrefix       = core.ProtectedKeyPrefix + "DRWA@convergenceAck@"
)

// qualSP238CEB frames, with the node's own marshaller and independently of
// the product's codec, a CEB body of the format DRWA/CEB/experimental1 for
// token with one authority set (purpose PROGRAM_ADMINISTRATION, set "bundle",
// version 1) whose content is material, the mandatory manifest/profile
// reference (identifier "manifest", version 1) with the same content, and no
// other dependency. It returns the body and the hash of the content.
func qualSP238CEB(t *testing.T, n *qualSP222Shard, token, epoch, material []byte) (body, reference []byte) {
	t.Helper()
	hasher := n.pcf.coreData.Hasher()
	hash := hasher.Compute(string(material))
	version := binary.BigEndian.AppendUint64(nil, 1)
	bundle := hasher.Compute(string(qualSP237Frame(t, n, []byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version, hash))))
	// The supply origin is an address the node computes to its own shard 0,
	// the origin shard the CEB names: the node is the token's supply-origin
	// shard, so the product's readiness writes the SupplyState there and the
	// seal's state item commits it. (It was 32 bytes of 7, which the
	// header-time node's coordinator maps to shard 1 while the CEB said 0.)
	supply := qualSP237Frame(t, n, []byte("SINGLE_ORIGIN_LOCAL_ROLE_ONLY"), bytes.Repeat([]byte{9}, 32), make([]byte, 4), nil, nil,
		[]byte("PROGRAM_CONTROLLED_ONLY"), []byte{1}, []byte("supply-set"))
	// The token type is a family the protocol serves (the fungible one): the
	// setup owner, which a shard's seal now asks, initializes and reads local
	// state only for the seven registered families. (It was the first NFT
	// type, 1, which no registration admits; the value was never asserted.)
	family, err := core.ConvertESDTTypeToUint32(core.FungibleESDT)
	require.NoError(t, err)
	return qualSP237Frame(t, n, []byte("DRWA/CEB/experimental1"), epoch, []byte("programme"), token, binary.BigEndian.AppendUint32(nil, family),
		[]byte("TOKEN_ID_WIDE"), nil, nil, supply, nil, nil, nil, nil, nil,
		qualSP237Frame(t, n, qualSP237Frame(t, n, []byte("PROGRAM_ADMINISTRATION"), []byte("bundle"), version, hash)), bundle,
		nil, []byte("TERMINAL_SAFE_V1"), hasher.Compute("admin state"), nil, []byte("burn-and-retire"), nil,
		hasher.Compute("terminal semantics"), nil, qualSP237Frame(t, n, []byte("manifest"), version, hash), nil, nil), hash
}

func qualSP237Frame(t *testing.T, n *qualSP222Shard, fields ...[]byte) []byte {
	t.Helper()
	raw, err := n.pcf.coreData.InternalMarshalizer().Marshal(batch.New(fields...))
	require.NoError(t, err)
	return raw
}

func qualSP237Put(t *testing.T, n *qualSP222Shard, key, value []byte) {
	t.Helper()
	system, err := n.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, n.store.SaveAccount(system))
	_, err = n.store.Commit()
	require.NoError(t, err)
}

func qualSP237Value(t *testing.T, n *qualSP222Shard, key []byte) []byte {
	t.Helper()
	system, err := n.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	value, _, err := system.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	return value
}

func qualSP237Seal(arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress),
		CallValue: big.NewInt(0), GasProvided: 500, CallType: vmData.AsynchronousCall, Arguments: arguments,
		CurrentTxHash: []byte("seal result hash")}, RecipientAddr: qualSP232System(),
		Function: drwa.LifecycleSealFunctionName}
}

// qualSP280Entry is the retained Destination entry these tests' seal and
// bootstrap-state legs carry as their last argument (DEFECTS item 80): eight
// bytes big-endian. The value is this test's own; the destination keeps
// min(entry, gas).
const qualSP280Entry = uint64(40)

// qualSP280Seal is a lifecycle seal leg: the call's arguments, then the
// retained Destination entry last (DEFECTS item 80).
func qualSP280Seal(arguments ...[]byte) *vmcommon.ContractCallInput {
	return qualSP237Seal(append(arguments, binary.BigEndian.AppendUint64(nil, qualSP280Entry))...)
}

func TestQualSP237SealThroughTheInstalledHook(t *testing.T) {
	native := qualSP222ShardNode(t, false)
	_, err := native.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.Error(t, err, "an ordinary node has no seal call")
	seal, err := native.pcf.installDRWALifecycleSeal(native.store, native.builtIns, nil)
	require.NoError(t, err)
	require.Nil(t, seal, "and gets no seal owner")
	_, err = native.hook.ProcessBuiltInFunction(qualSP280Seal([]byte(qualSP222Fresh), make([]byte, 8), []byte("OPEN")))
	require.Error(t, err)
	require.Zero(t, native.store.JournalLen())

	n := qualSP238HShardOf(t, 0)
	require.NoError(t, n.handler.BeginExecution())
	_, err = n.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.NoError(t, err, "the registry installation of a DRWA shard node installs the seal call")
	destination := drwaAdminEffectFunctionOf(n.builtIns)
	require.NotNil(t, destination)
	// The seal check is already on the destination: one per destination.
	_, err = n.pcf.installDRWALifecycleSeal(n.store, n.builtIns, destination)
	require.ErrorIs(t, err, drwa.ErrInvalidAdminEffect)
	_, err = n.pcf.installDRWALifecycleSeal(nil, n.builtIns, destination)
	require.ErrorIs(t, err, drwa.ErrLifecycleSeal, "the store is required")

	// The token becomes a member by the metachain's delta, and the shard holds
	// its lifecycle record and current CEB as the activation replication
	// leaves them.
	token, epoch := []byte(qualSP222Fresh), binary.BigEndian.AppendUint64(nil, 1)
	delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	hasher := n.pcf.coreData.Hasher()
	material := []byte("the authority bundle of that CEB")
	body, materialHash := qualSP238CEB(t, n, token, epoch, material)
	ceb := hasher.Compute(string(body))
	version := binary.BigEndian.AppendUint64(nil, 1)
	// The dependency hash, framed here from its definition (decision entry
	// 52, point 26-A): the tag, then the frames of the two references in the
	// order of their framed identities (the shorter kind first).
	dependencies := hasher.Compute(string(qualSP237Frame(t, n, []byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		qualSP237Frame(t, n, []byte("manifest-profile"), []byte("manifest"), version, materialHash),
		qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version, materialHash))))
	record := func(phase string) []byte { return qualSP237Frame(t, n, token, epoch, []byte(phase)) }
	lifecycleKey := append([]byte(qualSP237LifecyclePrefix), qualSP237Frame(t, n, token)...)
	qualSP237Put(t, n, lifecycleKey, record("SETUP"))
	qualSP237Put(t, n, append([]byte(qualSP237PointerPrefix), qualSP237Frame(t, n, token)...), qualSP237Frame(t, n, epoch, ceb))

	shards := n.pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	ids := make([][]byte, shards)
	for shard := uint32(0); shard < shards; shard++ {
		ids[shard] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set := qualSP237Frame(t, n, ids...)
	binding := qualSP237Frame(t, n, []byte("SETUP_LIFECYCLE"), hasher.Compute(string(qualSP237Frame(t, n, []byte("SETUP_LIFECYCLE"), token, epoch, ceb))),
		ceb, []byte("SETUP_SEALED"), token, epoch, hasher.Compute(string(record("SETUP_SEALED"))), dependencies,
		hasher.Compute(string(set)), set, qualSP237Frame(t, n, token, epoch, ceb), hasher.Compute(string(record("SETUP"))))

	refused := func(label string, input *vmcommon.ContractCallInput) {
		t.Helper()
		root, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		output, callErr := n.hook.ProcessBuiltInFunction(input)
		require.ErrorIs(t, callErr, drwa.ErrLifecycleSeal, label)
		require.Nil(t, output, label)
		after, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
	}
	// Copied into a user transaction, the same bytes are no seal.
	user := qualSP280Seal(token, epoch, []byte("SETUP_SEALED"), binding)
	user.CallerAddr, user.CallType = bytes.Clone(n.sender), vmData.DirectCall
	refused("user transaction", user)
	refused("OPEN before the seal", qualSP280Seal(token, epoch, []byte("OPEN")))
	altered := bytes.Clone(binding)
	altered[len(altered)-1] ^= 1
	refused("altered binding", qualSP280Seal(token, epoch, []byte("SETUP_SEALED"), altered))

	// SP2-26: the node's local dependency gate decides before the seal is
	// acknowledged. The node is built with the one CEB decoder (SP2-38), and
	// no other can be set. The exact seal is refused while the
	// CEB's body or its dependency is not in the shard's own state.
	exact := qualSP280Seal(token, epoch, []byte("SETUP_SEALED"), binding)
	refusedByGate := func(label string) {
		t.Helper()
		root, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		out, callErr := n.hook.ProcessBuiltInFunction(exact)
		require.Error(t, callErr, label)
		require.Nil(t, out, label)
		after, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
		require.Equal(t, record("SETUP"), qualSP237Value(t, n, lifecycleKey), label)
		require.Empty(t, qualSP237Value(t, n, append([]byte(qualSP237AckPrefix), hasher.Compute(string(binding))...)), label)
	}
	gate := drwaLocalDependencyGateOf(n.builtIns)
	require.NotNil(t, gate)
	require.Nil(t, drwaLocalDependencyGateOf(native.builtIns), "an ordinary node has no gate")
	require.Nil(t, drwa.LifecycleSealOf(destination), "another function is no seal call")
	require.Error(t, gate.InstallCEBDecoder(), "one decoder per node, installed when the node is built")
	refusedByGate("the CEB body is not in the shard's state")
	bodyKey := append([]byte(qualSP226BodyPrefix), qualSP237Frame(t, n, token, epoch)...)
	pointerKey := append([]byte(qualSP237PointerPrefix), qualSP237Frame(t, n, token)...)
	// Bytes that are no CEB of the format, stored and pointed to exactly:
	// the node's decoder refuses them.
	noCEB := []byte("the current CEB body")
	qualSP237Put(t, n, bodyKey, noCEB)
	qualSP237Put(t, n, pointerKey, qualSP237Frame(t, n, epoch, hasher.Compute(string(noCEB))))
	refusedByGate("the stored body is no CEB of the format")
	qualSP237Put(t, n, pointerKey, qualSP237Frame(t, n, epoch, ceb))
	qualSP237Put(t, n, bodyKey, body)
	refusedByGate("no dependency is in the shard's state")
	qualSP237Put(t, n, append([]byte(qualSP226MaterialPrefix), qualSP237Frame(t, n, []byte("manifest-profile"), []byte("manifest"), version)...), material)
	refusedByGate("the authority set is not in the shard's state")
	materialKey := append([]byte(qualSP226MaterialPrefix), qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version)...)
	qualSP237Put(t, n, materialKey, []byte("another authority bundle"))
	refusedByGate("the dependency in the shard's state has another hash")
	qualSP237Put(t, n, materialKey, material)

	// A shard applies the setup seal only over local setup state its setup
	// owner attests (DRWA SP2-38): the node gets that state by the product's
	// own readiness (Lane S's helper; it plants the Active activation replica
	// and says so). The refusals above ran, as they must, on the node without
	// it: the gate decides before the setup owner is asked.
	qualSP238SCompleteSetupStateForTheSeal(t, n, token, epoch, ceb, dependencies)()

	// The real hook hands the metachain's call to the owner: sealed, and
	// acknowledged in the same call.
	output, err := n.hook.ProcessBuiltInFunction(qualSP280Seal(token, epoch, []byte("SETUP_SEALED"), binding))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	// DEFECTS item 80 (before: 500, all the gas given): the call keeps its
	// leg's entry, 40 of the 500.
	require.Equal(t, uint64(500)-qualSP280Entry, output.GasRemaining)
	require.Equal(t, record("SETUP_SEALED"), qualSP237Value(t, n, lifecycleKey))
	require.Equal(t, hasher.Compute(string(qualSP237Frame(t, n, binding, binary.BigEndian.AppendUint32(nil, 0)))),
		qualSP237Value(t, n, append([]byte(qualSP237AckPrefix), hasher.Compute(string(binding))...)))
	sealed, err := n.store.Commit()
	require.NoError(t, err)
	_, err = n.hook.ProcessBuiltInFunction(qualSP280Seal(token, epoch, []byte("SETUP_SEALED"), binding))
	require.NoError(t, err)
	again, err := n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, sealed, again, "the same seal again writes nothing")
	_, err = n.hook.ProcessBuiltInFunction(qualSP280Seal(token, epoch, []byte("OPEN")))
	require.NoError(t, err)
	require.Equal(t, record("OPEN"), qualSP237Value(t, n, lifecycleKey))

	// A node whose record bound is not configured gets no gate and no seal.
	unbounded := qualSP225Factory(t, 0, true, n.store, integrationtests.CreateInMemoryShardAccountsDB())
	unbounded.drwaInitialProgrammeStartup.Limits.RecordBytes = 0
	nothing, err := unbounded.installDRWALifecycleSeal(n.store, qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer(), nil)
	require.Error(t, err)
	require.Nil(t, nothing)

	// A container that already has a function under the seal's name: the
	// registry installation of the node fails as a whole.
	taken := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
	require.NoError(t, taken.Add(drwa.LifecycleSealFunctionName, destination))
	require.Nil(t, drwaLocalDependencyGateOf(taken), "another function under the seal's name gives no gate")
	unbuilt := qualSP225Factory(t, 0, true, n.store, integrationtests.CreateInMemoryShardAccountsDB())
	handler, err := unbuilt.installDRWAShardRegistry(n.store, taken)
	require.Error(t, err)
	require.Nil(t, handler)
	require.Nil(t, unbuilt.drwaShardRegistrySource)

	// A container that already has another function under the name.
	other := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
	fresh, err := n.pcf.installDRWAAdminEffects(n.store, other, n.pcf.drwaShardRegistrySource)
	require.NoError(t, err)
	require.NoError(t, other.Add(drwa.LifecycleSealFunctionName, fresh))
	_, err = n.pcf.installDRWALifecycleSeal(n.store, other, fresh)
	require.Error(t, err, "one seal call per container")
}

func TestQualSP237SealOriginExistsOnlyOnTheMetachainOfADRWADeployment(t *testing.T) {
	// The state of a node at its owners' construction holds the budget
	// limits its genesis committed (SP2-29 item 7 A): the same three this
	// test starts its nodes with.
	accounts := qualSP238BudgetStub(100, 1<<20, 10)
	validator := &processMocks.HeaderValidatorMock{}
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16,
		Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}

	meta, _ := qualSP222Factory(t)
	meta.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId, NoShards: 3}}
	meta.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	meta.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	meta.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	meta.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: limits}
	meta.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	owner, err := meta.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	installed, isMeta := owner.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	seal := installed.DRWALifecycleSealOrigin()
	require.NotNil(t, seal)
	require.False(t, seal.IsInterfaceNil())

	// It is the owner of the setup family on the node's host: the family is
	// taken, and installing it a second time is refused.
	host := installed.DRWAConvergenceHost()
	require.False(t, installed.bootstrapReadiness.matches(host, meta.bootstrapReadinessArgs(accounts)), "no readiness owner was installed without the mandatory bounds")
	_, _, err = meta.installDRWALifecycleSealOrigin(nil, host, installed.DRWACarrierFunding())
	require.ErrorIs(t, err, drwa.ErrLifecycleSeal, "no native dependency store")
	require.Error(t, host.SetFamilyOwner(drwa.ConvergenceFamilySetup, seal))
	_, _, err = meta.installDRWALifecycleSealOrigin(accounts, host, installed.DRWACarrierFunding())
	require.Error(t, err)
	_, _, err = meta.installDRWALifecycleSealOrigin(accounts, host, nil)
	require.ErrorIs(t, err, drwa.ErrLifecycleSeal, "the funding owner is required")
	// The retirement slot is installed but has no native selected producer;
	// the bootstrap family still needs the authority-body bounds.
	require.True(t, host.HasFamilyOwner(drwa.ConvergenceFamilyRetirement))
	require.Error(t, host.SetFamilyOwner(drwa.ConvergenceFamilyRetirement, seal))
	require.NoError(t, host.SetFamilyOwner(drwa.ConvergenceFamilyBootstrap, seal))

	// With the bounds of a validated limit set the node also owns the
	// bootstrap readiness family (SP2-38); with only some of them the node is
	// refused.
	bounded, _ := qualSP222Factory(t)
	bounded.bootstrapComponents = meta.bootstrapComponents
	bounded.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	bounded.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	bounded.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	withBounds := limits
	withBounds.FieldBytes, withBounds.RoleBytes, withBounds.Members = 512, 64, 5
	bounded.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: withBounds}
	bounded.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	owner, err = bounded.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	boundedOwners := owner.(*drwaMetaFinalityImport)
	boundedHost := boundedOwners.DRWAConvergenceHost()
	require.True(t, boundedOwners.bootstrapReadiness.matches(boundedHost, bounded.bootstrapReadinessArgs(accounts)), "same constructed owner and native source")
	_, err = bounded.installDRWABootstrapReadinessOrigin(accounts, boundedHost)
	require.Error(t, err, "the native bootstrap family is already installed")
	require.Error(t, boundedHost.SetFamilyOwner(drwa.ConvergenceFamilyBootstrap, seal), "the bootstrap family is taken")
	require.Error(t, boundedHost.SetFamilyOwner(drwa.ConvergenceFamilySetup, seal))
	require.Error(t, boundedHost.SetFamilyOwner(drwa.ConvergenceFamilyRetirement, seal))
	partial := withBounds
	partial.Members = 0
	bounded.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: partial}
	_, err = bounded.newDRWAFinalityImport(accounts, validator)
	require.ErrorIs(t, err, drwa.ErrBootstrapReadiness)

	// An execution shard has no origin.
	shard, _ := qualSP222Factory(t)
	shard.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	shard.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: limits}
	shard.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	owner, err = shard.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	_, isMeta = owner.(*drwaMetaFinalityImport)
	require.False(t, isMeta)
}

// SP2-38: an execution shard of a DRWA deployment whose limits carry the
// bounds of authority bodies has the protected call DRWABootstrapState in its
// processing container, over the node's one dependency gate and the shard's
// admin-effect destination; a call that is not the metachain contract's
// asynchronous call is refused through the real hook with nothing written.
// Limits without those bounds give no call; a partial set refuses.
func TestQualSP238BootstrapStateCallOnAShardNode(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	require.NoError(t, n.handler.BeginExecution())
	_, err := n.builtIns.Get(drwa.BootstrapStateFunctionName)
	require.Error(t, err, "these limits carry no bound of authority bodies: no call")
	gate, adminEffects := drwaLocalDependencyGateOf(n.builtIns), drwaAdminEffectFunctionOf(n.builtIns)
	require.NotNil(t, gate)
	require.NotNil(t, adminEffects)

	limits := &n.pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes = 512, 64
	require.ErrorIs(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, adminEffects, gate), drwa.ErrBootstrapState, "a partial set of bounds")
	limits.Members = 5
	require.NoError(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, adminEffects, gate))
	_, err = n.builtIns.Get(drwa.BootstrapStateFunctionName)
	require.NoError(t, err)
	require.Error(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, adminEffects, gate), "the name is taken once")
	require.ErrorIs(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, nil, gate), drwa.ErrBootstrapState, "the applied-leg reader is required")
	require.ErrorIs(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, adminEffects, nil), drwa.ErrBootstrapState, "the gate is required")

	call := func() *vmcommon.ContractCallInput {
		arguments := make([][]byte, 11)
		for i := range arguments {
			arguments[i] = []byte{byte(i + 1)}
		}
		arguments[0] = []byte(qualSP222Fresh)
		// DEFECTS item 80: the retained Destination entry last.
		arguments = append(arguments, binary.BigEndian.AppendUint64(nil, qualSP280Entry))
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: 500, CallType: vmData.AsynchronousCall, Arguments: arguments, CurrentTxHash: []byte("bootstrap state result hash")},
			RecipientAddr: qualSP232System(), Function: drwa.BootstrapStateFunctionName}
	}
	for label, change := range map[string]func(*vmcommon.ContractCallInput){
		"a user transaction": func(i *vmcommon.ContractCallInput) {
			i.CallerAddr, i.CallType = bytes.Clone(n.sender), vmData.DirectCall
		},
		"ten arguments":          func(i *vmcommon.ContractCallInput) { i.Arguments = append(i.Arguments[:10:10], i.Arguments[11]) },
		"a binding that is none": func(*vmcommon.ContractCallInput) {},
	} {
		input := call()
		change(input)
		root, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		output, callErr := n.hook.ProcessBuiltInFunction(input)
		require.Error(t, callErr, label)
		require.Nil(t, output, label)
		after, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
	}
}
