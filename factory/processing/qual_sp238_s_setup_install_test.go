package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualSP238SCEB frames, with the test's own framing, a fungible CEB body of
// the format DRWA/CEB/experimental1 whose supply origin is on the node's own
// shard: one authority set and the mandatory manifest reference, both with
// material as content, plan burn-and-retire.
func qualSP238SCEB(t *testing.T, n *qualSP222Shard, token, epoch, origin, material []byte) (body, reference []byte) {
	t.Helper()
	hasher := n.pcf.coreData.Hasher()
	hash := hasher.Compute(string(material))
	version := binary.BigEndian.AppendUint64(nil, 1)
	bundle := hasher.Compute(string(qualSP237Frame(t, n, []byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version, hash))))
	supply := qualSP237Frame(t, n, []byte("SINGLE_ORIGIN_LOCAL_ROLE_ONLY"), origin, make([]byte, 4), nil, nil,
		[]byte("PROGRAM_CONTROLLED_ONLY"), []byte{1}, []byte("supply-set"))
	return qualSP237Frame(t, n, []byte("DRWA/CEB/experimental1"), epoch, []byte("programme"), token, []byte{0, 0, 0, 0},
		[]byte("TOKEN_ID_WIDE"), nil, nil, supply, nil, nil, nil, nil, nil,
		qualSP237Frame(t, n, qualSP237Frame(t, n, []byte("PROGRAM_ADMINISTRATION"), []byte("bundle"), version, hash)), bundle,
		nil, []byte("TERMINAL_SAFE_V1"), hasher.Compute("admin state"), nil, []byte("burn-and-retire"), nil,
		hasher.Compute("terminal semantics"), nil, qualSP237Frame(t, n, []byte("manifest"), version, hash), nil, nil), hash
}

// qualSP238SShardNode is qualSP222ShardNode (a shard node built through the
// production factory, with the shard registry installed) whose hook also
// gives header time in milliseconds from epoch 12, as the nodes of the
// header-time tests (qualSP224ShardNode).
func qualSP238SShardNode(t *testing.T, deployment bool, prepare ...func(*processComponentsFactory)) *qualSP222Shard {
	t.Helper()
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	store := qualSP225ShardStore(t, sender)
	pcf := qualSP225Factory(t, 0, deployment, store, integrationtests.CreateInMemoryShardAccountsDB())
	qualSP224SupernovaFrom12(pcf)
	pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		return 0
	}
	for _, change := range prepare {
		change(pcf)
	}
	builtIns := qualSP225BuiltIns(t, pcf, store)
	handler, err := pcf.installDRWAShardRegistry(store, builtIns.BuiltInFunctionContainer())
	require.NoError(t, err)
	factory, err := pcf.createVMFactoryShard(store, &testscommon.MissingTrieNodesNotifierStub{}, builtIns.BuiltInFunctionContainer(),
		&testscommon.ESDTTransferParserStub{}, &sync.RWMutex{}, pcf.config.SmartContractsStorage, builtIns.NFTStorageHandler(),
		builtIns.ESDTGlobalSettingsHandler(), &testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	require.NoError(t, builtIns.SetPayableHandler(hook))
	return &qualSP222Shard{qualSP225Shard: &qualSP225Shard{pcf: pcf, store: store, hook: hook, sender: sender, another: another}, handler: handler,
		builtIns: builtIns.BuiltInFunctionContainer()}
}

func qualSP238SPhase(arguments ...[]byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress),
		CallValue: big.NewInt(0), GasProvided: 500, CallType: vmData.AsynchronousCall, Arguments: arguments,
		CurrentTxHash: []byte("setup phase result hash")}, RecipientAddr: qualSP232System(), Function: drwa.SetupPhaseFunctionName}
}

// The setup phase call on a shard node built by the factory (SP2-38, the
// setup half). An ordinary node has no such call. A DRWA shard node has it in
// its processing built-ins, refuses it until the node's time source is bound,
// and then, through the installed hook, initializes the shard's SupplyState
// of an activated token and acknowledges readiness; a user transaction naming
// the call, and a quiescence call (no accumulator source is installed on any
// node), are refused.
func TestQualSP238SSetupPhaseCallOnAShardNode(t *testing.T) {
	native := qualSP238SShardNode(t, false)
	_, err := native.builtIns.Get(drwa.SetupPhaseFunctionName)
	require.Error(t, err, "an ordinary node has no setup phase call")
	require.Nil(t, native.pcf.drwaSetupShard)
	require.NoError(t, native.pcf.bindDRWASetupShardTime(native.hook, native.store), "nothing to bind on an ordinary node")
	_, err = native.hook.ProcessBuiltInFunction(qualSP238SPhase([]byte(qualSP222Fresh), make([]byte, 8), []byte("SETUP_READY_ACK"), []byte{1}))
	require.Error(t, err)
	require.Zero(t, native.store.JournalLen())

	n := qualSP238SShardNode(t, true)
	require.NoError(t, n.handler.BeginExecution())
	installed, err := n.builtIns.Get(drwa.SetupPhaseFunctionName)
	require.NoError(t, err, "the registry installation of a DRWA shard node installs the setup phase call")
	require.Same(t, n.pcf.drwaSetupShard, drwa.SetupShardOf(installed))
	sealFunction, err := n.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.NoError(t, err)
	seal := drwa.LifecycleSealOf(sealFunction)
	require.NotNil(t, seal, "the node's lifecycle seal")
	require.Same(t, drwaLocalDependencyGateOf(n.builtIns), seal.Dependencies(), "one dependency gate per node")
	require.Error(t, n.pcf.installDRWASetupShard(n.store, n.builtIns, seal), "the name is taken once")
	require.ErrorIs(t, n.pcf.installDRWASetupShard(n.store, n.builtIns, nil), drwa.ErrSetupShard, "the seal is required")
	// The installer gave the seal its source of this shard's setup readiness:
	// a second source is refused.
	require.ErrorIs(t, seal.SetSetupReadiness(n.pcf.drwaSetupShard), drwa.ErrLifecycleSeal, "the seal has its readiness source, once")
	// A seal that already has its source stops a second installation even
	// into another container: the installer returns the seal's refusal and
	// the node's setup owner stays the first one.
	first := n.pcf.drwaSetupShard
	require.ErrorIs(t, n.pcf.installDRWASetupShard(n.store, vmBuiltins.NewBuiltInFunctionContainer(), seal), drwa.ErrLifecycleSeal)
	require.Same(t, first, n.pcf.drwaSetupShard)
	// A node whose limits carry no record bound constructs no setup owner.
	bound := n.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes
	n.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes = 0
	require.Error(t, n.pcf.installDRWASetupShard(n.store, vmBuiltins.NewBuiltInFunctionContainer(), seal), "no record bound")
	n.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes = bound
	require.Same(t, first, n.pcf.drwaSetupShard)

	// As registration, activation and its replication leave the shard.
	token, epoch := []byte(qualSP222Fresh), binary.BigEndian.AppendUint64(nil, 1)
	delta := qualSP237Seal(token, make([]byte, 8), make([]byte, 8))
	delta.Function = drwa.RegistryDeltaFunctionName
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())
	hasher := n.pcf.coreData.Hasher()
	origin := bytes.Repeat([]byte{7}, 32)
	require.Equal(t, uint32(0), n.pcf.bootstrapComponents.ShardCoordinator().ComputeId(origin), "the supply origin is on this shard")
	material := []byte("the authority bundle of that CEB")
	body, materialHash := qualSP238SCEB(t, n, token, epoch, origin, material)
	ceb := hasher.Compute(string(body))
	version := binary.BigEndian.AppendUint64(nil, 1)
	dependencies := hasher.Compute(string(qualSP237Frame(t, n, []byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		qualSP237Frame(t, n, []byte("manifest-profile"), []byte("manifest"), version, materialHash),
		qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version, materialHash))))
	record := qualSP237Frame(t, n, token, epoch, []byte("SETUP"))
	qualSP237Put(t, n, append([]byte(core.ProtectedKeyPrefix+"DRWA@registration@activation@"), token...),
		qualSP237Frame(t, n, token, hasher.Compute("intent"), []byte("Active"), hasher.Compute("readiness")))
	qualSP237Put(t, n, append([]byte(qualSP237LifecyclePrefix), qualSP237Frame(t, n, token)...), record)
	qualSP237Put(t, n, append([]byte(qualSP226BodyPrefix), qualSP237Frame(t, n, token, epoch)...), body)
	qualSP237Put(t, n, append([]byte(qualSP237PointerPrefix), qualSP237Frame(t, n, token)...), qualSP237Frame(t, n, epoch, ceb))
	for _, reference := range [][]byte{qualSP237Frame(t, n, []byte("manifest-profile"), []byte("manifest"), version),
		qualSP237Frame(t, n, []byte("authority:PROGRAM_ADMINISTRATION"), []byte("bundle"), version)} {
		qualSP237Put(t, n, append([]byte(qualSP226MaterialPrefix), reference...), material)
	}
	shards := n.pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	ids := make([][]byte, shards)
	for shard := uint32(0); shard < shards; shard++ {
		ids[shard] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set := qualSP237Frame(t, n, ids...)
	binding := qualSP237Frame(t, n, []byte("SETUP_LIFECYCLE"), hasher.Compute(string(qualSP237Frame(t, n, []byte("SETUP_LIFECYCLE"), token, epoch, ceb))),
		ceb, []byte("SETUP_READY_ACK"), token, epoch, hasher.Compute(string(record)), dependencies,
		hasher.Compute(string(set)), set, qualSP237Frame(t, n, token, epoch, ceb), ceb)
	ready := func() *vmcommon.ContractCallInput {
		// The retained destination work last (DEFECTS 80; format only).
		return qualSP238SPhase(token, epoch, []byte("SETUP_READY_ACK"), binding, binary.BigEndian.AppendUint64(nil, 60000))
	}
	refused := func(label string, input *vmcommon.ContractCallInput) {
		t.Helper()
		root, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		output, callErr := n.hook.ProcessBuiltInFunction(input)
		require.Error(t, callErr, label)
		require.Nil(t, output, label)
		after, rootErr := n.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
	}

	// The block in execution, as the block processor installs it in the hook.
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err, "the header's coordinates are DRWA-enabled on this node")
	defer end()

	refused("before the node's time source is bound", ready())
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))
	require.ErrorIs(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store), drwa.ErrSetupShard, "bound once")
	user := ready()
	user.CallerAddr, user.CallType = bytes.Clone(n.sender), vmData.DirectCall
	refused("a user transaction naming the call", user)
	refused("quiescence: no accumulator source is installed on a product node", qualSP238SPhase(token, epoch, []byte("DRWAQuiescenceAck"), binding, binary.BigEndian.AppendUint64(nil, 60000)))

	supplyKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@supply@"), qualSP237Frame(t, n, token)...)
	require.Empty(t, qualSP237Value(t, n, supplyKey))
	// Part A 4.1: "A shard accepts a setup effect only after its own local
	// setup-readiness state is canonical". The node's seal gate, with the
	// source the factory gave it: the shard holds the record SETUP of epoch 1
	// and has not yet produced its readiness, so a setup leg is refused.
	setupLeg := drwa.AdminEffect{TokenID: token, Binding: "CURRENT_CEB", Epoch: 1}
	require.ErrorIs(t, seal.VerifyAdminEffect(setupLeg), drwa.ErrLifecycleSeal, "before this shard's readiness")
	output, err := n.hook.ProcessBuiltInFunction(ready())
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	// After the shard's own readiness the same leg passes the gate; a leg of
	// another epoch, and a leg of a token this shard gave no readiness for
	// but holds a SETUP record of, do not.
	require.NoError(t, seal.VerifyAdminEffect(setupLeg), "after this shard's readiness")
	require.ErrorIs(t, seal.VerifyAdminEffect(drwa.AdminEffect{TokenID: token, Binding: "CURRENT_CEB", Epoch: 2}), drwa.ErrLifecycleSeal)
	unready := []byte("UNREADY-abcdef")
	qualSP237Put(t, n, append([]byte(qualSP237LifecyclePrefix), qualSP237Frame(t, n, unready)...), qualSP237Frame(t, n, unready, epoch, []byte("SETUP")))
	require.ErrorIs(t, seal.VerifyAdminEffect(drwa.AdminEffect{TokenID: unready, Binding: "CURRENT_CEB", Epoch: 1}), drwa.ErrLifecycleSeal,
		"another token in SETUP on this shard without its readiness")
	qualSP237Put(t, n, append([]byte(qualSP237LifecyclePrefix), qualSP237Frame(t, n, unready)...), nil)
	require.Equal(t, [][]byte{[]byte("DRWASetupPhase"), token, epoch, []byte("SETUP_READY_ACK")}, output.ReturnData)
	// The exact initialized SupplyState of a fungible token on its origin
	// shard, framed here; no PositionTrackingState under burn-and-retire.
	require.Equal(t, qualSP237Frame(t, n, []byte{0, 0, 0, 1}, token, []byte{0, 0, 0, 0}, origin, make([]byte, 4), nil, nil, nil, make([]byte, 8)),
		qualSP237Value(t, n, supplyKey))
	require.Empty(t, qualSP237Value(t, n, append([]byte(core.ProtectedKeyPrefix+"DRWA@positions@"), qualSP237Frame(t, n, token)...)))
	require.Equal(t, hasher.Compute(string(qualSP237Frame(t, n, binding, make([]byte, 4)))),
		qualSP237Value(t, n, append([]byte(qualSP237AckPrefix), hasher.Compute(string(binding))...)), "the phase's acknowledgement item of shard 0")
	require.Equal(t, qualSP237Frame(t, n, []byte("DRWA/OPEN_EFFECTS/experimental1"), token, make([]byte, 8), make([]byte, 32)),
		qualSP237Value(t, n, append([]byte(core.ProtectedKeyPrefix+"DRWA@openEffects@"), qualSP237Frame(t, n, token)...)), "the accumulator exists from now on")
}

// The setup seal and the open are registered as lease-bound operations of a
// metachain node only where the node has the registration ingress (which no
// product code switches on), once, over the node's own setup origin; on a
// node without the ingress, without a classification owner or import owner,
// and on an ordinary node, nothing is registered. The operations registered
// here refuse: neither the seal's token-admin precondition nor the source of
// the token's emergency head exists on any node.
func TestQualSP238SSetupOperationsAreInstalledOnlyWithTheIngress(t *testing.T) {
	noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	build := func(switched bool) (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true)
		if switched {
			node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
			require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		}
		return node, qualSP238Owners(t, node)
	}
	names := []string{vm.DRWASetupSealFunction, vm.DRWASetupOpenFunction}
	require.Equal(t, []string{"DRWASealSetup", "DRWAOpenProgram"}, names)
	for _, name := range names {
		require.True(t, vm.IsDRWALeaseOperation(name), name)
	}

	// No registration ingress: nothing is installed.
	node, owners := build(false)
	require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
	require.Nil(t, node.pcf.drwaSetupOperations)
	for _, name := range names {
		require.NoError(t, node.owner.SetLeaseOperation(name, noop), "%s was not registered", name)
	}
	require.NoError(t, node.owner.SetDriverOperation("DRWAOpenSetupPhase", func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) {
		return nil, 0, nil
	}), "no driver was registered")

	// The ingress: both operations are registered, once.
	node, owners = build(true)
	require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
	require.NotNil(t, node.pcf.drwaSetupOrigin)
	require.NotNil(t, node.pcf.drwaSetupOperations)
	for _, name := range names {
		require.ErrorIs(t, node.owner.SetLeaseOperation(name, noop), drwa.ErrInvalidRegistryRegistration, "%s is registered", name)
	}
	// Its driver operations and the readers of its two carriers' callbacks
	// are registered on the dispatch: a second registration is refused.
	drive := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) { return nil, 0, nil }
	read := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, nil }
	for _, function := range []string{"DRWAOpenSetupPhase", "DRWARedriveSetupPhase", "DRWARedriveLifecycleSeal"} {
		require.ErrorIs(t, node.owner.SetDriverOperation(function, drive), drwa.ErrInvalidRegistryRegistration, "%s is registered", function)
	}
	for _, carrier := range []string{drwa.SetupPhaseFunctionName, drwa.LifecycleSealFunctionName} {
		require.ErrorIs(t, node.owner.SetCarrierOutcome(carrier, read), drwa.ErrInvalidRegistryRegistration, "%s is read", carrier)
	}
	require.Error(t, node.pcf.installDRWASetupOperations(node.owner, owners), "once")
	require.NotNil(t, owners.DRWAOpenEffects(), "the metachain's accumulator is the operations' source")

	// No classification owner, another kind of import owner, an ordinary node.
	node, owners = build(true)
	require.NoError(t, node.pcf.installDRWASetupOperations(nil, owners))
	require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, nil))
	require.Nil(t, node.pcf.drwaSetupOperations)
	ordinary := qualSP238IngressNode(t, false)
	require.NoError(t, ordinary.pcf.installDRWASetupOperations(ordinary.owner, owners))
	require.Nil(t, ordinary.pcf.drwaSetupOperations)
}

// On a metachain node that has the presenter of phase acknowledgements (the
// activation ingress with the bootstrap family's owner), the setup installer
// puts its three phases on that one presenter, each once: a shard's
// acknowledgement of a setup phase is then served by the presenter's own
// driver operation. On a node without the presenter the installer installs
// its operations and no phase.
func TestQualSP238SSetupPhasesAreInstalledOnTheNodesPresenter(t *testing.T) {
	node := qualSP238IngressNode(t, true)
	node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
	require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
	owners := qualSP238Owners(t, node)
	limits := &node.pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
	qualSP238BindBootstrapReadiness(t, node, owners)
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	presenter := owners.DRWAPhaseAcknowledgements()
	require.NotNil(t, presenter)

	require.Equal(t, []string{"SETUP_READY_ACK", "SETUP_SEALED", "DRWAQuiescenceAck"}, drwa.SetupPhaseNames())
	require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))
	origin := node.pcf.drwaSetupOrigin
	require.NotNil(t, origin)
	for _, phase := range drwa.SetupPhaseNames() {
		source, check, err := origin.Phase(phase)
		require.NoError(t, err, phase)
		require.NotNil(t, source, phase)
		require.ErrorIs(t, presenter.SetPhase(drwa.ConvergenceFamilySetup, phase, source, check), drwa.ErrPhaseAcknowledgement, "%s is installed, once", phase)
	}
	// Both installers' names are registered once each on the one dispatch:
	// the seal's reader is this installer's, the bootstrap and activation
	// readers the phase drivers'.
	read := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, nil }
	for _, carrier := range []string{drwa.SetupPhaseFunctionName, drwa.LifecycleSealFunctionName, drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		require.ErrorIs(t, node.owner.SetCarrierOutcome(carrier, read), drwa.ErrInvalidRegistryRegistration, carrier)
	}

	// The control: before the setup installer ran, the presenter admits a
	// setup phase's source (so the refusal above is the installer's doing).
	bare := qualSP238IngressNode(t, true)
	bare.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
	require.NoError(t, bare.pcf.installDRWARegistrationIngress(bare.owner))
	bareOwners := qualSP238Owners(t, bare)
	bareLimits := &bare.pcf.drwaInitialProgrammeStartup.Limits
	bareLimits.FieldBytes, bareLimits.RoleBytes, bareLimits.Members = 2048, 64, 8
	qualSP238BindBootstrapReadiness(t, bare, bareOwners)
	require.NoError(t, bare.pcf.installDRWAActivationIngress(bare.owner, bareOwners))
	source, check, err := origin.Phase("SETUP_READY_ACK")
	require.NoError(t, err)
	require.NoError(t, bareOwners.DRWAPhaseAcknowledgements().SetPhase(drwa.ConvergenceFamilySetup, "SETUP_READY_ACK", source, check))
}

// A name of the setup half already taken on the node's dispatch, or a setup
// phase already installed on the presenter, stops the installer with an
// error: it never continues with part of its operations registered silently
// by another owner. Each case is one name taken before the installer runs.
func TestQualSP238SSetupInstallerStopsWhenAnyOfItsNamesIsTaken(t *testing.T) {
	noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	drive := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) { return nil, 0, nil }
	read := func(*vmcommon.ContractCallInput) (uint64, error) { return 0, nil }
	build := func() (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true)
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		qualSP238BindBootstrapReadiness(t, node, owners)
		require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
		return node, owners
	}
	// The control: with nothing taken the installer completes.
	node, owners := build()
	require.NoError(t, node.pcf.installDRWASetupOperations(node.owner, owners))

	for label, take := range map[string]func(*qualSP225Node, *drwaMetaFinalityImport) error{
		"the seal's operation": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetLeaseOperation(vm.DRWASetupSealFunction, noop)
		},
		"the open's operation": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetLeaseOperation(vm.DRWASetupOpenFunction, noop)
		},
		"the first driver": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetDriverOperation("DRWAOpenSetupPhase", drive)
		},
		"the last driver": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetDriverOperation("DRWARedriveLifecycleSeal", drive)
		},
		"the setup phase call's reader": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetCarrierOutcome(drwa.SetupPhaseFunctionName, read)
		},
		"the lifecycle seal's reader": func(n *qualSP225Node, _ *drwaMetaFinalityImport) error {
			return n.owner.SetCarrierOutcome(drwa.LifecycleSealFunctionName, read)
		},
		"a setup phase on the presenter": func(_ *qualSP225Node, o *drwaMetaFinalityImport) error {
			source, check, err := node.pcf.drwaSetupOrigin.Phase("DRWAQuiescenceAck")
			if err != nil {
				return err
			}
			return o.DRWAPhaseAcknowledgements().SetPhase(drwa.ConvergenceFamilySetup, "DRWAQuiescenceAck", source, check)
		},
	} {
		n, o := build()
		require.NoError(t, take(n, o), label)
		require.Error(t, n.pcf.installDRWASetupOperations(n.owner, o), label)
	}

	// An ingress without a bound on a certificate's validity is refused by
	// the ingress's own installer, so the setup installer never sees one: its
	// own refusal of such bounds is not reachable through the factory.
	unbounded := qualSP238IngressNode(t, true)
	unbounded.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{}
	require.Error(t, unbounded.pcf.installDRWARegistrationIngress(unbounded.owner))

	// The shard's time source cannot be bound without the node's hook.
	shard := qualSP238SShardNode(t, true)
	require.Error(t, shard.pcf.bindDRWASetupShardTime(nil, shard.store))
}

// The installer builds on the node's own owners and stops with an error when
// one of them is missing or is not this node's: the seal origin (the setup
// origin is built over it), the open-effect accumulator (the open's source),
// a coordinator that is not the metachain's, and a time source that reads
// another store than the node's. Each case is one owner changed by the test
// on a node on which the installer otherwise completes (the control of the
// test above); nothing of the setup half is kept on the factory afterwards.
func TestQualSP238SSetupInstallerStopsWithoutTheOwnersItBuildsOn(t *testing.T) {
	build := func() (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true)
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		qualSP238BindBootstrapReadiness(t, node, owners)
		require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
		return node, owners
	}
	foreign, _ := build()
	require.NotNil(t, foreign.hook)
	for label, change := range map[string]func(n *qualSP225Node, o *drwaMetaFinalityImport){
		"no seal origin": func(_ *qualSP225Node, o *drwaMetaFinalityImport) { o.lifecycleSeal = nil },
		"no accumulator": func(_ *qualSP225Node, o *drwaMetaFinalityImport) { o.openEffects = nil },
		"no classified admin history": func(n *qualSP225Node, o *drwaMetaFinalityImport) {
			n.pcf.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 1}
			o.adminEffects = nil
		},
		"a shard coordinator": func(n *qualSP225Node, _ *drwaMetaFinalityImport) {
			n.pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).SelfIDCalled = func() uint32 { return 0 }
		},
		"a time source over another store": func(n *qualSP225Node, _ *drwaMetaFinalityImport) { n.pcf.drwaMetaHeaderTime.source = foreign.hook },
	} {
		n, o := build()
		change(n, o)
		require.Error(t, n.pcf.installDRWASetupOperations(n.owner, o), label)
		require.Nil(t, n.pcf.drwaSetupOrigin, label)
		require.Nil(t, n.pcf.drwaSetupOperations, label)
		require.Nil(t, n.pcf.drwaSetupDrivers, label)
	}
}

// On a factory-built metachain node whose native execution has its time
// source (Lane H's factory lease world), the setup installer binds that one
// source to the setup drivers, and it decides: with no header in evaluation
// a driver operation is refused for want of a context; in a block before the
// node's enforcement it is refused with the hook's before-enforcement answer;
// in an enforced block the context is issued and the operation goes on to
// its own checks (here refused for a token the node does not hold — a
// refusal that is no longer the missing context). Through the node's system
// VM each is a user error with nothing sent. K.13 P07: "Only under the joint
// predicate can protected consumer become eligible; ordinary path remains
// upstream".
func TestQualSP238SSetupDriversOnAFactoryBuiltMetachainNodeNeedAHeaderTimeContext(t *testing.T) {
	// A genesis with the budget limits qualSP238HOwners starts its node with (Lane E, SP2-29 item 7 A).
	w := qualSP238HLeaseNew(t, qualSP238HRegisteredStore(t,
		qualSP225GenesisStoreBudget(t, 100, 1<<20, 50), "FRESH-abcdef"))
	pcf := w.node.pcf
	require.False(t, check.IfNil(pcf.drwaMetaHeaderTime.source), "the node's native execution has its time source")
	// The world's constructor runs the setup installer after the activation
	// ingress, as production does: a second installation is refused.
	require.Error(t, pcf.installDRWASetupOperations(w.node.owner, w.owners))
	drivers := pcf.drwaSetupDrivers
	require.NotNil(t, drivers)
	require.ErrorIs(t, drivers.SetHeaderTimeSource(w.node.hook), drwa.ErrSetupDriver, "the installer bound the node's source: a second is refused")

	token := []byte("FRESH-abcdef")
	call := func() *vmcommon.ContractCallInput {
		return qualSP225ESDTCall("DRWAOpenSetupPhase", token, []byte("SETUP_READY_ACK"))
	}
	throughTheNode := func(label string) {
		output, err := w.node.system.RunSmartContractCall(call())
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, output.ReturnCode, label)
		require.Empty(t, output.OutputAccounts, label)
	}
	begin := func(header *block.MetaBlockV3) {
		raw, err := w.source.ProtoMarshalizer.Marshal(header)
		require.NoError(t, err)
		require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	}

	// No header in evaluation.
	_, contextErr := w.node.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, contextErr, drwa.ErrInactiveHeaderTime)
	_, _, err := drivers.Drive(call(), 1000)
	require.ErrorIs(t, err, drwa.ErrSetupDriver)
	require.ErrorIs(t, err, drwa.ErrInactiveHeaderTime, "refused for want of a context")
	throughTheNode("no header in evaluation")

	// A block before the node's enforcement.
	early := &block.MetaBlockV3{Nonce: 40, Round: 400, Epoch: 11, TimestampMs: 1234000, ChainID: []byte("inert-chain")}
	_, endEarly, contextErr := qualSP224Evaluate(t, w.node.hook, early)
	require.ErrorIs(t, contextErr, drwa.ErrHeaderTimeBeforeEnforcement)
	_, _, err = drivers.Drive(call(), 1000)
	require.ErrorIs(t, err, drwa.ErrSetupDriver)
	require.ErrorIs(t, err, drwa.ErrHeaderTimeBeforeEnforcement, "refused with the hook's before-enforcement answer")
	throughTheNode("a block before enforcement")
	endEarly()

	// An enforced block: the context is issued; what refuses now is the
	// operation's own check of the token.
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: 1234567, ChainID: []byte("inert-chain")}
	begin(header)
	_, _, contextErr = qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, contextErr)
	_, _, err = drivers.Drive(call(), 1000)
	require.ErrorIs(t, err, drwa.ErrSetupDriver)
	require.NotErrorIs(t, err, drwa.ErrInactiveHeaderTime, "with a context the refusal is the operation's own")
	throughTheNode("an enforced block, a token the node does not hold")
}
