package processing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// qualSP238HSupplyOrigin is the supply-origin address of the world's CEBs:
// every factory-built shard of the world computes it to shard 1.
var qualSP238HSupplyOrigin = bytes.Repeat([]byte{7}, 32)

// TEST-ONLY signing-set oracle for the classified synthetic R1 fixture.
type qualSP238HR1ProofReadiness struct {
	*consensusMock.HeaderSigVerifierMock
}

func (*qualSP238HR1ProofReadiness) RequireDRWASigningSet(uint32, uint32) error { return nil }

// qualSP238HShardOf is qualSP222ShardNode for any execution shard: a shard
// node built through the production factory, with the shard registry and
// everything the registry installation installs, and NO test binding source.
func qualSP238HShardOf(t *testing.T, shard uint32) *qualSP222Shard {
	t.Helper()
	sender, another := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	store := qualSP225ShardStore(t, sender)
	pcf := qualSP225Factory(t, shard, true, store, integrationtests.CreateInMemoryShardAccountsDB())
	// SET: the node's hasher is the one the test account stores' tries are
	// built with, as on a node, where there is one hasher.
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	// SET: the bounds of authority bodies in the node's limits (a validated
	// limit set carries them; the test factory's does not), so that the
	// factory itself installs the bootstrap-state and activation-state calls.
	limits := &pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
	// SET: header time in milliseconds from epoch 12, as the nodes of the
	// header-time tests.
	qualSP224SupernovaFrom12(pcf)
	pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	pcf.bootstrapComponents.ShardCoordinator().(*testscommon.ShardsCoordinatorMock).ComputeIdCalled = func(address []byte) uint32 {
		if bytes.Equal(address, core.ESDTSCAddress) {
			return core.MetachainShardId
		}
		// SET: one address every node of the world computes to shard 1, for
		// a CEB's supply origin (the current-lifecycle reader compares the
		// origin's computed shard with the shard the CEB names).
		if bytes.Equal(address, qualSP238HSupplyOrigin) {
			return 1
		}
		return shard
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
	// The shard's setup owner gets the node's time source once its hook
	// exists, as in production (blockProcessorCreator.go, after the VM factory).
	require.NoError(t, pcf.bindDRWASetupShardTime(hook, store))
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440, Nonce: 5, ShardID: shard}))
	return &qualSP222Shard{qualSP225Shard: &qualSP225Shard{pcf: pcf, store: store, hook: hook, sender: sender, another: another}, handler: handler,
		builtIns: builtIns.BuiltInFunctionContainer()}
}

// SP2-38, the path of one registration with EVERY node built by the
// production factory — the metachain node with its production-built owners
// and three execution-shard nodes — and NO test binding source on any shard.
// From a member as a registration leaves it, everything that follows is the
// product's own: the member's delta is produced in the driver's VM output
// (the metachain's driver through its system VM) and delivered by the world,
// each shard applies it through its installed
// hook, each callback is credited through the system VM, the readiness is
// opened by the driver, and the six real readiness legs (type and
// burn-normalisation, three shards) are admitted by each shard's own
// installed binding source and applied. The metachain's own derivation of
// each applied-leg item then agrees with what each shard holds.
//
// The shards' committed states are then finalised under the metachain by a
// chain the world constructs (no consensus runs here), and each of the six
// legs is acknowledged by the driver from canonical evidence of the applied
// item, verified by the metachain node's own production reader; the
// readiness verifies after the last leg and not before.
//
// With the three records a registration writes PLANTED in the product's
// formats (the consumed intent, the association and the readiness phase; the
// product's own readers accept them, or the path would stop there), the
// metachain's driver replicates the bootstrap state, each shard applies the
// call through its hook and writes its two acknowledgement items, the new
// states are finalised, and DRWAAcknowledgePhase credits each shard from the
// evidence of both items: the phase record shows all three shards credited
// and stays PENDING.
//
// The path STOPS before the activation, which completes the phase: it is a
// lease-bound operation reached only by a signed original through the
// transaction processor, and it needs authority heads, a decision record,
// installed sets, the action-class list and certificates that no product
// transaction can produce today. What the world plants, sets or constructs
// is marked PLANTED / SET / CONSTRUCTED below and listed in the evidence
// record.
func TestQualSP238RegistrationPathWithEveryNodeFactoryBuilt(t *testing.T) {
	qualSP238HPathTo(t, nil)
}

// qualSP238HRegistering plants what a registration leaves for one token.
type qualSP238HRegistering func(t *testing.T, store *state.AccountsDB, marshaller marshal.Marshalizer, hash func([]byte) []byte,
	domain, token []byte) *qualSP238HRegistered

// qualSP238HReached is the world at the end of the registration path: every
// shard credited, the phase PENDING.
type qualSP238HReached struct {
	lease       *qualSP238HLease
	shards      []*qualSP222Shard
	token       string
	domain      []byte
	registered  *qualSP238HRegistered
	final       *qualSP238HFinal
	hash        func([]byte) []byte
	frame       func(...[]byte) []byte
	run         func(*vmcommon.ContractCallInput) *vmcommon.VMOutput
	apply       func(uint32, *vmcommon.ContractCallInput, string)
	phaseStatus func() (string, []byte)
	// endEvaluation ends the evaluation of the consuming header the path
	// leaves open on the metachain's hook, for a continuation that installs
	// its own consuming header.
	endEvaluation func()
}

// phaseStatusOrNone is the phase's status, or "(no record)" when the phase
// record is absent.
func (r *qualSP238HReached) phaseStatusOrNone() (string, []byte) {
	account, err := r.lease.node.user.LoadAccount(core.SystemAccountAddress)
	if err != nil {
		return "(no account)", nil
	}
	value, _, err := account.(state.UserAccountHandler).RetrieveValue(r.registered.phaseKey)
	if err != nil || len(value) == 0 {
		return "(no record)", nil
	}
	return r.phaseStatus()
}

// qualSP238HRegisteringByTransaction registers a token on the factory-built
// metachain node by the product's own transactions, on the world's lease,
// and returns what the path reads of a registration - read from the node's
// state, with the token the native contract gave. It runs before the
// member's delta is driven, with the metachain block in execution opened;
// the path then plants NOTHING of the registration: not the contract's token
// record, not the member's funding, withheld record and accumulator, not
// the three registration records.
type qualSP238HRegisteringByTransaction func(t *testing.T, lease *qualSP238HLease, shards []*qualSP222Shard, domain []byte) *qualSP238HRegistered

// qualSP238HPathTo runs the registration path; register, when given, plants
// the registration's records instead of qualSP238HRegister.
func qualSP238HPathTo(t *testing.T, register qualSP238HRegistering, families ...string) *qualSP238HReached {
	return qualSP238HPathWith(t, register, nil, families...)
}

// qualSP238HPathByTransaction runs the registration path for a token that
// byTransaction registers by the product's transactions (see its type).
func qualSP238HPathByTransaction(t *testing.T, byTransaction qualSP238HRegisteringByTransaction, families ...string) *qualSP238HReached {
	require.NotNil(t, byTransaction)
	return qualSP238HPathWith(t, nil, byTransaction, families...)
}

// qualSP238HClassifiedR1 selects the same labelled synthetic R1 window for
// the main factory world and its copied processing fixtures.
func qualSP238HClassifiedR1(t *testing.T) func(*processComponentsFactory) {
	return func(pcf *processComponentsFactory) {
		// This labelled synthetic world selects the classified metachain R1
		// window before the factory creates its finality owner and receiver.
		effective := qualS1EffectiveConfigs(t)
		pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
		pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 596000\n")
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		var pinErr error
		pcf.drwaConfigurationCandidate, pinErr = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective,
			path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, pinErr)
	}
}

func qualSP238HPathWith(t *testing.T, register qualSP238HRegistering, byTransaction qualSP238HRegisteringByTransaction, families ...string) *qualSP238HReached {
	return qualSP238HPathWithStore(t, nil, nil, register, byTransaction, families...)
}

// A supplied store lets economic probes observe the exact factory route.
func qualSP238HPathWithStore(t *testing.T, supplied *state.AccountsDB, hashes *x70BAHashMeter, register qualSP238HRegistering, byTransaction qualSP238HRegisteringByTransaction, families ...string) *qualSP238HReached {
	family := qualSP238HFamilyOf(families)
	if register == nil {
		register = func(t *testing.T, store *state.AccountsDB, marshaller marshal.Marshalizer, hash func([]byte) []byte, domain, token []byte) *qualSP238HRegistered {
			return qualSP238HRegisterFamily(t, store, marshaller, hash, domain, token, family)
		}
	}
	token := "FRESH-abcdef"
	genesis, classes := qualSP238HGenesis(t, supplied)
	var err error
	if byTransaction == nil {
		// PLANTED: the token record in the ESDT contract's storage, which a
		// registration transaction would have created (no registration
		// transaction runs: its certificates and authority heads have no
		// ingress). Match the immutable registrationCreationProfile and
		// D98: special roles enabled for all families, create-role
		// transfer enabled only for the six creator families.
		contractAccount, loadErr := genesis.LoadAccount(core.ESDTSCAddress)
		require.NoError(t, loadErr)
		record, marshalErr := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
			TokenName: []byte("FreshToken"), TickerName: []byte("FRESH"), TokenType: []byte(family),
			CanAddSpecialRoles: true, CanTransferNFTCreateRole: family != core.FungibleESDT})
		require.NoError(t, marshalErr)
		require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
		require.NoError(t, genesis.SaveAccount(contractAccount))
		_, err = genesis.Commit()
		require.NoError(t, err)
	}

	// The metachain node: built by the production factory with a complete
	// validation source and its processors (qualSP238HLeaseNew, the world of
	// the lease test); SET there: the two switches no product code sets, the
	// activation entry's price and capacities, the price of a phase
	// acknowledgement, prices, limits, proof verifier, flags, header time.
	classified := qualSP238HClassifiedR1(t)
	lease := qualSP238HLeaseNewWithFactory(t, genesis, func(pcf *processComponentsFactory) {
		classified(pcf)
		if hashes != nil {
			pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = hashes
		}
		if supplied != nil {
			limits := &pcf.drwaInitialProgrammeStartup.Limits
			limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 128, 131072, 128
		}
	}, func(pcf *processComponentsFactory) {
		if hashes == nil {
			return
		}
		// Test-only priced mirror: use the same pinned V9 carrier schedule
		// before the installed factory constructs its native owner.
		raw, readErr := os.ReadFile("testdata/x70_op01_gas_schedule.json")
		require.NoError(t, readErr)
		var schedule map[string]map[string]uint64
		require.NoError(t, json.Unmarshal(raw, &schedule))
		pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(schedule)
	})
	if hashes != nil {
		lease.source.Hasher = hashes
	}
	meta, owners := lease.node, lease.owners
	// The closed action-class list is in the metachain's state, written by
	// the product's genesis from the minimum the test gave it.
	genesisAccount, err := meta.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	committed, _, err := genesisAccount.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + "DRWA@param@actionClasses"))
	require.NoError(t, err)
	list := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(list, committed))
	require.Len(t, list.Data, len(classes), "one entry per class the genesis was given")
	require.True(t, owners.DRWAConvergenceHost().HasFamilyOwner(drwa.ConvergenceFamilyBootstrap),
		"the node's construction installed the bootstrap family's owner from its limits")
	shards := []*qualSP222Shard{qualSP238HShardOf(t, 0), qualSP238HShardOf(t, 1), qualSP238HShardOf(t, 2)}
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
		// No test binding source: the factory's own is the only one.
		require.ErrorIs(t, drwaAdminEffectFunctionOf(s.builtIns).SetGenesisBindingSource(&qualSP232Binding{}), drwa.ErrInvalidAdminEffect,
			"the factory installed the shard's registration source")
	}
	// SET: one deployment identity for the four nodes, opened as the identity
	// owner's tests open it (the product opens it in the factory's Create).
	identity := qualA77Identity(t)
	for _, pcf := range []*processComponentsFactory{meta.pcf, shards[0].pcf, shards[1].pcf, shards[2].pcf} {
		unit, openErr := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
			identity, qualA77IdentityFresh(identity))
		require.NoError(t, openErr)
		t.Cleanup(func() { _ = unit.Close() })
	}
	// SET: the metachain block in execution, opened on the production import
	// owner exactly as the block processor opens it (process/block
	// drwaFinalityImport.go). Without it every production owner refuses.
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	// Native registration writes the token association before any carrier
	// driver runs. This planted world must follow that ordering as well.
	var registered *qualSP238HRegistered
	if byTransaction == nil {
		registered = register(t, meta.user, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, identity.Domain(), []byte(token))
		registered.token = []byte(token)
		_, err = meta.user.Commit()
		require.NoError(t, err)
	}
	header := &block.MetaBlockV3{Nonce: 29, Round: 459, Epoch: 12, ChainID: []byte("unit-chain"),
		PrevHash: hasher.Compute("synthetic prior metachain block")}
	raw, err := marshaller.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))

	// PLANTED: the member as a registration leaves it, on the PRODUCTION
	// funding and effects owners, and the token's open-effect accumulator
	// initialized as a registration initializes it.
	initialCallbackGas := uint64(60_000)
	if byTransaction != nil {
		// The product's registration: nothing of it is planted.
		registered = byTransaction(t, lease, shards, identity.Domain())
		require.NotNil(t, registered)
		require.NotEmpty(t, registered.token, "the token the native contract gave")
		token = string(registered.token)
	} else {
		member := binary.BigEndian.AppendUint64([]byte(token), 0)
		fundingGas := uint64(4000 + 3*60000)
		if hashes != nil {
			price, priceErr := owners.DRWACarrierFunding().CurrentPrice(drwa.RegistryDeltaCarrierClass)
			require.NoError(t, priceErr)
			fundingGas = price.Source + 3*(price.Destination+max(price.Success, price.Refund)+price.Completion)
			initialCallbackGas = price.Completion + 10_000
		}
		_, err = owners.DRWACarrierFunding().Accept(drwa.RegistryDeltaCarrierClass, member, 3, fundingGas)
		require.NoError(t, err)
		require.NoError(t, owners.DRWARegistrationEffects().Withhold(meta.user, []byte(token), 0, nil))
		require.NoError(t, owners.DRWAOpenEffects().Initialize([]byte(token)))
	}

	run := func(input *vmcommon.ContractCallInput) *vmcommon.VMOutput {
		t.Helper()
		output, runErr := meta.system.RunSmartContractCall(input)
		require.NoError(t, runErr)
		return output
	}
	apply := func(shard uint32, call *vmcommon.ContractCallInput, hash string) {
		t.Helper()
		call.CurrentTxHash = []byte(hash)
		result, callErr := shards[shard].hook.ProcessBuiltInFunction(call)
		require.NoError(t, callErr, "shard %d: %s", shard, call.Function)
		require.Equal(t, vmcommon.Ok, result.ReturnCode, "shard %d: %s", shard, call.Function)
	}

	// The member's delta: the metachain's driver through the system VM, the
	// shard's hook, and its non-crediting callback through the system VM.
	refused := qualSP225ESDTCall(drwa.RegistrationReadinessFunctionName, []byte(token))
	refused.CurrentTxHash, refused.GasProvided = hasher.Compute("too early"), 1<<30
	qualSP238HDRWARefusal(t, run(refused), "no readiness before every shard acknowledged the member")
	for shard := uint32(0); shard < 3; shard++ {
		sent := run(qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, shard)))
		require.Equal(t, vmcommon.Ok, sent.ReturnCode, sent.ReturnMessage)
		calls := qualSP222Released(t, sent, uint8(shard))
		require.Len(t, calls, 1)
		require.Equal(t, drwa.RegistryDeltaFunctionName, calls[0].Function)
		apply(shard, calls[0], "delta")
		acknowledged, ackErr := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
		require.NoError(t, ackErr)
		require.False(t, acknowledged)
		require.Equal(t, vmcommon.Ok, run(qualSP238Callback(token, 0, uint8(shard), initialCallbackGas)).ReturnCode)
		qualSP238HPlantRegistryFinal(t, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, shards[shard].store, shard, []byte(token))
	}
	callbackAcknowledged, ackErr := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
	require.NoError(t, ackErr)
	require.False(t, callbackAcknowledged, "callbacks cannot credit the canonical registry member")
	// The installed receiving owner credits only a final shard member and its
	// marker under the same S/H/M/B chain. The helper constructs the header
	// chain and two trie witnesses; the four-argument native driver verifies
	// them through the factory's canonical reader.
	_, err = meta.user.Commit()
	require.NoError(t, err)
	owners.EndBlock(true)
	registryFinal := qualSP238HFinalize(t, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, shards,
		qualSP238HChainStart{30, hasher.Compute(string(raw))})
	qualSP238HBeginFinal(t, owners, meta.user, registryFinal)
	registryMemberKey := qualSP238HRegistryFinalKey(t, marshaller, []byte(token))
	markerKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@membership@"), token...)
	for shard := uint32(0); shard < 3; shard++ {
		credit := qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, shard),
			registryFinal.evidence(int(shard), shards[shard].store, registryMemberKey), registryFinal.evidence(int(shard), shards[shard].store, markerKey))
		credit.CurrentTxHash, credit.GasProvided = hasher.Compute("canonical registry credit"), 1<<30
		result := run(credit)
		require.Equal(t, vmcommon.Ok, result.ReturnCode, "shard %d: %s", shard, result.ReturnMessage)
	}
	acknowledged, err := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
	require.NoError(t, err)
	require.True(t, acknowledged, "every factory-built shard applied the delta and answered")
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
	}

	// The readiness, opened by the driver; its six legs applied by the three
	// shards under their own binding source.
	open := qualSP225ESDTCall(drwa.RegistrationReadinessFunctionName, []byte(token))
	open.CurrentTxHash, open.GasProvided = hasher.Compute("the driving transaction"), 1<<30
	opened := run(open)
	require.Equal(t, vmcommon.Ok, opened.ReturnCode, opened.ReturnMessage)
	ids, err := owners.DRWABurnForAllReadiness().Effects([]byte(token))
	require.NoError(t, err)
	require.Len(t, ids, 2, "the type effect and the burn-normalisation effect")
	itemKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	for shard := uint32(0); shard < 3; shard++ {
		legs := qualSP222Released(t, opened, uint8(shard))
		require.Len(t, legs, 2)
		for i, leg := range legs {
			require.Equal(t, drwa.AdminEffectFunctionName, leg.Function)
			apply(shard, leg, "leg"+string(rune('a'+i)))
		}
		s := shards[shard]
		account, loadErr := s.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		item, _, readErr := account.(state.UserAccountHandler).RetrieveValue(itemKey)
		require.NoError(t, readErr)
		require.Len(t, item, 2, "shard %d", shard)
		require.Zero(t, item[0]&4, "shard %d: burn-for-all clear", shard)
		require.NotZero(t, item[1], "shard %d: typed", shard)
		// What the shard holds as applied is what the metachain derives for
		// this effect, this shard and this token.
		for _, id := range ids {
			key, value, appliedErr := drwaAdminEffectFunctionOf(s.builtIns).AppliedLeg(id)
			require.NoError(t, appliedErr, "shard %d", shard)
			derived, deriveErr := owners.DRWABurnForAllReadiness().AppliedLeg([]byte(token), id, shard, value)
			require.NoError(t, deriveErr, "shard %d", shard)
			require.Equal(t, key, derived, "shard %d", shard)
		}
	}

	// Before any shard state is final, nothing is credited: bytes that are no
	// canonical evidence are refused and the readiness does not verify.
	early := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, ids[0], binary.BigEndian.AppendUint32(nil, 0), []byte("no evidence exists"))
	early.CurrentTxHash, early.GasProvided = hasher.Compute("acknowledge"), 1<<30
	qualSP238HDRWARefusal(t, run(early))
	require.Error(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)))

	// The shards' committed states finalised under the metachain
	// (CONSTRUCTED: see qualSP238HFinalize), and the consuming metachain
	// block opened as the block in execution.
	_, err = meta.user.Commit()
	require.NoError(t, err)
	owners.EndBlock(true)
	final := qualSP238HFinalize(t, marshaller, func(raw []byte) []byte { return hasher.Compute(string(raw)) }, shards,
		qualSP238HChainStart{34, registryFinal.consumerHash})
	qualSP238HBeginFinal(t, owners, meta.user, final)

	// Each leg acknowledged by the driver through the system VM, from the
	// canonical evidence of the applied item in the shard's finalised state,
	// verified by the metachain node's own production reader.
	for _, id := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			key, _, appliedErr := drwaAdminEffectFunctionOf(shards[shard].builtIns).AppliedLeg(id)
			require.NoError(t, appliedErr)
			evidence := final.evidence(int(shard), shards[shard].store, key)
			// Another shard's evidence of its own item is not this leg's.
			other := (shard + 1) % 3
			otherKey, _, otherErr := drwaAdminEffectFunctionOf(shards[other].builtIns).AppliedLeg(id)
			require.NoError(t, otherErr)
			foreign := final.evidence(int(other), shards[other].store, otherKey)
			wrong := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, id, binary.BigEndian.AppendUint32(nil, shard), foreign)
			wrong.CurrentTxHash, wrong.GasProvided = hasher.Compute("acknowledge"), 1<<30
			qualSP238HDRWARefusal(t, run(wrong), "shard %d: another shard's evidence", shard)
			require.Error(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)), "not ready before the last leg")
			acknowledge := qualSP225ESDTCall(drwa.AdminEffectAcknowledgeFunctionName, id, binary.BigEndian.AppendUint32(nil, shard), evidence)
			acknowledge.CurrentTxHash, acknowledge.GasProvided = hasher.Compute("acknowledge"), 1<<30
			credited := run(acknowledge)
			require.Equal(t, vmcommon.Ok, credited.ReturnCode, "shard %d: %s", shard, credited.ReturnMessage)
		}
	}
	require.NoError(t, owners.DRWABurnForAllReadiness().Verify([]byte(token)),
		"the registration's readiness is established on the metachain from the three shards' final states")

	require.NoError(t, owners.DRWABurnForAllReadiness().VerifyRegistrationMaterialization([]byte(token), []byte(family)),
		"the native registration materialization must also match the committed manager and family profile")

	_, err = meta.user.Commit()
	require.NoError(t, err)
	replicate := qualSP225ESDTCall(drwa.BootstrapStateReplicateFunctionName, []byte(token))
	replicate.CurrentTxHash, replicate.GasProvided = hasher.Compute("replicate"), 1<<30
	// The factory gave the drivers the node's time source: with no header in
	// evaluation on the metachain's hook the exact replication is refused
	// and hands nothing on; SET: the consuming header installed as the block
	// processor installs it, and the same call is admitted.
	unevaluated := run(replicate)
	qualSP238HDRWARefusal(t, unevaluated, "no header in evaluation")
	require.Empty(t, unevaluated.OutputAccounts)
	_, endReplication, evalErr := qualSP224Evaluate(t, meta.hook, final.consumer)
	require.NoError(t, evalErr)
	replicated := run(replicate)
	endReplication()
	require.Equal(t, vmcommon.Ok, replicated.ReturnCode, replicated.ReturnMessage)
	h := func(raw []byte) []byte { return hasher.Compute(string(raw)) }
	frame := func(fields ...[]byte) []byte {
		raw, marshalErr := marshaller.Marshal(batch.New(fields...))
		require.NoError(t, marshalErr)
		return raw
	}
	ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), h(registered.binding)...)
	stateKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@bootstrapStateAck@"), h(registered.binding)...)
	// Each shard applies its bootstrap-state call through its hook, inside a
	// header in evaluation (SET: installed as the block processor installs
	// it), and writes its two acknowledgement items in one journal.
	for shard := uint32(0); shard < 3; shard++ {
		calls := qualSP222Released(t, replicated, uint8(shard))
		require.Len(t, calls, 1)
		require.Equal(t, drwa.BootstrapStateFunctionName, calls[0].Function)
		_, end, evalErr := qualSP224Evaluate(t, shards[shard].hook, qualSP224Header(shard, 12, 440, 1234567))
		require.NoError(t, evalErr)
		apply(shard, calls[0], "bootstrap state")
		end()
		account, loadErr := shards[shard].store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		for _, key := range [][]byte{ackKey, stateKey} {
			item, _, readErr := account.(state.UserAccountHandler).RetrieveValue(key)
			require.NoError(t, readErr)
			require.NotEmpty(t, item, "shard %d", shard)
		}
	}

	// The shards' new states finalised (CONSTRUCTED), and each shard's
	// acknowledgement presented by DRWAAcknowledgePhase through the system
	// VM: the evidence of both items and what the shard hashed.
	_, err = meta.user.Commit()
	require.NoError(t, err)
	owners.EndBlock(true)
	previous := final.consumerHash
	final = qualSP238HFinalize(t, marshaller, h, shards, qualSP238HChainStart{38, previous})
	qualSP238HBeginFinal(t, owners, meta.user, final)
	// SET: the consuming header in evaluation on the metachain's hook, for
	// the acknowledgements' driver calls.
	_, endEvaluation, evalErr := qualSP224Evaluate(t, meta.hook, final.consumer)
	require.NoError(t, evalErr)
	typeKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	memberKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@membership@"), token...)
	phaseStatus := func() (string, []byte) {
		account, loadErr := meta.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		value, _, readErr := account.(state.UserAccountHandler).RetrieveValue(registered.phaseKey)
		require.NoError(t, readErr)
		fields := &batch.Batch{}
		require.NoError(t, marshaller.Unmarshal(fields, value))
		require.Len(t, fields.Data, 5)
		require.Equal(t, registered.binding, fields.Data[0], "the phase record is under the binding the test derived")
		return string(fields.Data[1]), fields.Data[2]
	}
	status, bitmap := phaseStatus()
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{0}, bitmap)
	for shard := uint32(0); shard < 3; shard++ {
		s := shards[shard]
		account, loadErr := s.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, loadErr)
		typeItem, _, readErr := account.(state.UserAccountHandler).RetrieveValue(typeKey)
		require.NoError(t, readErr)
		var applied [][]byte
		for _, id := range ids {
			key, value, appliedErr := drwaAdminEffectFunctionOf(s.builtIns).AppliedLeg(id)
			require.NoError(t, appliedErr)
			applied = append(applied, key, value)
		}
		ackEvidence := final.evidence(int(shard), s.store, ackKey)
		stateEvidence := final.evidence(int(shard), s.store, stateKey)
		presentWithEvidence := func(executed []byte, burn byte, ack, stateProof []byte) *vmcommon.VMOutput {
			call := qualSP225ESDTCall(drwa.PhaseAcknowledgeFunctionName, []byte(drwa.ConvergenceFamilyBootstrap), []byte(drwa.BootstrapReadinessPhase),
				[]byte(token), binary.BigEndian.AppendUint32(nil, shard), executed, ack,
				stateProof, h(frame(typeKey, typeItem)), []byte{burn}, frame(applied...), h(frame(memberKey, []byte{1})))
			call.CurrentTxHash, call.GasProvided = hasher.Compute("present"), 1<<30
			return run(call)
		}
		present := func(executed []byte, burn byte) *vmcommon.VMOutput {
			return presentWithEvidence(executed, burn, ackEvidence, stateEvidence)
		}
		rootBeforeRefusal, rootErr := meta.user.RootHash()
		require.NoError(t, rootErr)
		journalBeforeRefusal := meta.user.JournalLen()
		refuseUnchanged := func(name string, output *vmcommon.VMOutput) {
			t.Helper()
			qualSP238HDRWARefusal(t, output, "shard %d: %s", shard, name)
			rootAfterRefusal, rootErr := meta.user.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, rootBeforeRefusal, rootAfterRefusal, name)
			require.Equal(t, journalBeforeRefusal, meta.user.JournalLen(), name)
		}
		refuseUnchanged("another executed header than the evidence's", present(h([]byte("another executed header")), 0))
		refuseUnchanged("a carried burn-for-all flag", present(h(final.executed[shard]), 4))
		refuseUnchanged("missing canonical ACK proof", presentWithEvidence(h(final.executed[shard]), 0, nil, stateEvidence))
		other := (shard + 1) % 3
		foreignProof := final.evidence(int(other), shards[other].store, ackKey)
		refuseUnchanged("another shard's ACK proof", presentWithEvidence(h(final.executed[shard]), 0, foreignProof, stateEvidence))
		credited := present(h(final.executed[shard]), 0)
		require.Equal(t, vmcommon.Ok, credited.ReturnCode, "shard %d: %s", shard, credited.ReturnMessage)
		status, bitmap = phaseStatus()
		require.Equal(t, "PENDING", status, "the phase completes only in the activation")
		require.Equal(t, byte(1)<<(shard+1)-1, bitmap[0], "shards 0..%d credited", shard)
	}

	// Every shard is credited; the phase is completed by the activation.
	return &qualSP238HReached{lease: lease, shards: shards, token: token, domain: identity.Domain(), registered: registered, final: final,
		hash: h, frame: frame, run: run, apply: apply, phaseStatus: phaseStatus, endEvaluation: endEvaluation}
}

// qualSP238HSchedule prices every carrier class of the registration path.
// PLANTED: no repository schedule file has a carrier section (owner entry 59:
// provisional prices live in tests and the generated localnet configuration).
func qualSP238HSchedule() map[string]map[string]uint64 {
	section := map[string]uint64{}
	for _, class := range []string{drwa.RegistryDeltaCarrierClass, drwa.AdminEffectCarrierClass, drwa.BootstrapStateCarrierClass,
		drwa.ActivationStateCarrierClass, drwa.SetupPhaseCarrierClass, drwa.LifecycleSealCarrierClass} {
		section[class+"Source"], section[class+"Destination"] = 4000, 60000
		if class == drwa.RegistryDeltaCarrierClass {
			section[class+"Destination"] = 0
		}
		section[class+"Success"], section[class+"Refund"], section[class+"Completion"] = 9000, 0, 51000
	}
	return map[string]map[string]uint64{drwa.CarrierCostSection: section}
}

// qualSP238HOwners is qualSP238Owners with that schedule: the metachain
// node's production-built import owner and everything constructed with it.
func qualSP238HOwners(t *testing.T, node *qualSP225Node) *drwaMetaFinalityImport {
	t.Helper()
	selected := node.pcf.drwaInitialProgrammeStartup.Limits.Clone()
	complete := selected.Files > 0 && selected.FileBytes > 0 && selected.Validate() == nil
	_, activationMetered := node.pcf.coreData.(*factoryMock.CoreComponentsMock).Hash.(*x70BAHashMeter)
	// Complete A1 and explicitly metered BA mirrors keep their selected
	// schedule and hasher. The existing partial H-world controls retain theirs.
	if !complete && !activationMetered {
		node.pcf.gasSchedule = testscommon.NewGasScheduleNotifierMock(qualSP238HSchedule())
		node.pcf.coreData.(*factoryMock.CoreComponentsMock).Hash = integrationtests.TestHasher
	}
	node.pcf.drwaHeaderProofVerifier = &qualSP238HR1ProofReadiness{HeaderSigVerifierMock: &consensusMock.HeaderSigVerifierMock{}}
	node.pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	// SET: the metachain's coordinator computes the world's supply-origin
	// address to shard 1, as every shard node of the world does (the
	// current-lifecycle reader compares it with the shard the CEB names);
	// every other address stays the mock's default, the node's own shard.
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId,
		ComputeIdCalled: func(address []byte) uint32 {
			if bytes.Equal(address, qualSP238HSupplyOrigin) {
				return 1
			}
			return core.MetachainShardId
		}}}
	startup := *node.pcf.drwaInitialProgrammeStartup
	// An explicit complete profile supplied by a focused synthetic genesis
	// test takes precedence over this helper world's usual partial defaults.
	// The production constructor still validates it against committed genesis.
	startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20,
		NewRecordsPerEpoch: 50, FieldBytes: 2048, RoleBytes: 64, Members: 8,
		AdmissionRole: []byte("admission role of the test"), IndependentRole: []byte("independent role of the test")}
	if complete {
		startup.Limits = *selected
	} else if selected.Records == 128 && selected.RetainedBytes == 131072 && selected.NewRecordsPerEpoch == 128 {
		startup.Limits.Records, startup.Limits.RetainedBytes, startup.Limits.NewRecordsPerEpoch = selected.Records, selected.RetainedBytes, selected.NewRecordsPerEpoch
	}
	if node.pcf.drwaInitialProgrammeCompanion.NativeHistory != (config.DRWANativeHistoryLimits{}) {
		// The separate-history fixture selects its native ACK bound before
		// this helper supplies the rest of the H world's common limits.
		startup.Limits.AggregateBytes = node.pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes
	}
	if selected.Files > 0 && selected.FileBytes > 0 && selected.Validate() == nil {
		startup.Limits = *selected
	}
	node.pcf.drwaInitialProgrammeStartup = &startup
	// SET: ONE flag handler for the node - the one the node and its ESDT
	// contract were built with (qualSP225Flags, header time from epoch 12) -
	// with the dynamic-token flag turned on in it; nothing is replaced. (Until
	// 30 November this line REPLACED the components' handler with one that had
	// the dynamic flag only: the contract kept the first handler, with the
	// dynamic flag off, and everything built afterwards read the second, which
	// had no ESDTFlag - two handlers on one node, on which the factory's family
	// support refuses every family. Found by Lane E.)
	// Also on, as on a node of that age: the metadata continuous-cleanup
	// flag, with which the ESDT contract gives a new token the global burn
	// role (esdt.go addBurnRoleAndSendToAllShards) - without it the DRWA
	// creator's burn normalisation never runs on this world (asked by Lane E,
	// measured on its registering world: three results per shard with it, one
	// without).
	built := node.pcf.coreData.EnableEpochsHandler().(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
	built.AddActiveFlags(common.DynamicESDTFlag, common.ESDTMetadataContinuousCleanupFlag)
	inEpoch := built.IsFlagEnabledInEpochCalled
	built.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		if flag == common.DynamicESDTFlag || flag == common.ESDTMetadataContinuousCleanupFlag {
			return true
		}
		return inEpoch(flag, epoch)
	}
	owner, err := node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	installed, isMeta := owner.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	return installed
}

// PLANTED: the registry final member that the native origin-local importer
// would promote after its authenticated delivery. This fixture has no shard
// importer or selected delivery; the test credits it only through the real
// canonical reader and never treats the planted bytes as a live outcome.
func qualSP238HRegistryFinalKey(t *testing.T, marshaller marshal.Marshalizer, token []byte) []byte {
	t.Helper()
	framed, err := marshaller.Marshal(batch.New(append([]byte("registry-member/"), token...)))
	require.NoError(t, err)
	return append([]byte(core.ProtectedKeyPrefix+"DRWA@head@final@"), framed...)
}

func qualSP238HPlantRegistryFinal(t *testing.T, marshaller marshal.Marshalizer, hash func([]byte) []byte,
	store *state.AccountsDB, shard uint32, token []byte, selectedOrdinal ...uint64) {
	t.Helper()
	ordinal := uint64(0)
	if len(selectedOrdinal) != 0 {
		require.Len(t, selectedOrdinal, 1)
		ordinal = selectedOrdinal[0]
	}
	executed, err := marshaller.Marshal(&block.HeaderV3{Nonce: 11, Round: 441, Epoch: 12, ShardID: shard, ChainID: []byte("unit-chain")})
	require.NoError(t, err)
	body := binary.BigEndian.AppendUint64(nil, ordinal)
	body = binary.BigEndian.AppendUint64(body, 30)
	body = append(body, hash([]byte("synthetic metachain origin"))...)
	body = append(body, hash([]byte("synthetic delivery SCR"))...)
	value, err := marshaller.Marshal(batch.New(append([]byte("registry-member/"), token...),
		binary.BigEndian.AppendUint64(nil, 0), nil, body, hash(executed)))
	require.NoError(t, err)
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(qualSP238HRegistryFinalKey(t, marshaller, token), value))
	require.NoError(t, store.SaveAccount(account))
}

// qualSP238HCreditCopiedRegistry closes the copied fixtures' callback-only
// registration leg. The final member is synthetic fixture material, while
// the marker is written by each factory-built shard's native delta. Credit
// still passes through the installed four-argument driver and canonical R1.
func qualSP238HCreditCopiedRegistry(t *testing.T, meta *qualSP225Node, owners *drwaMetaFinalityImport,
	shards []*qualSP222Shard, current *block.MetaBlockV3, ordinals map[string]uint64,
	selectedCosts ...map[uint32]uint64) *qualSP238HFinal {
	t.Helper()
	require.LessOrEqual(t, len(selectedCosts), 1)
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	hash := func(raw []byte) []byte { return hasher.Compute(string(raw)) }
	for token, ordinal := range ordinals {
		acknowledged, err := owners.DRWARegistrationEffects().MemberAcknowledged([]byte(token))
		require.NoError(t, err)
		require.False(t, acknowledged, "native callbacks do not credit the canonical registry member")
		for shard, s := range shards {
			qualSP238HPlantRegistryFinal(t, marshaller, hash, s.store, uint32(shard), []byte(token), ordinal)
		}
	}
	_, err := meta.user.Commit()
	require.NoError(t, err)
	owners.EndBlock(true)
	currentRaw, err := marshaller.Marshal(current)
	require.NoError(t, err)
	final := qualSP238HFinalize(t, marshaller, hash, shards,
		qualSP238HChainStart{current.Nonce + 1, hash(currentRaw)})
	qualSP238HBeginFinal(t, owners, meta.user, final)
	markerPrefix := []byte(core.ProtectedKeyPrefix + "DRWA@membership@")
	for token := range ordinals {
		memberKey := qualSP238HRegistryFinalKey(t, marshaller, []byte(token))
		markerKey := append(bytes.Clone(markerPrefix), token...)
		for shard, s := range shards {
			credit := qualSP225ESDTCall(drwa.RegistryDeltaRedriveFunctionName, []byte(token), binary.BigEndian.AppendUint32(nil, uint32(shard)),
				final.evidence(shard, s.store, memberKey), final.evidence(shard, s.store, markerKey))
			credit.CurrentTxHash, credit.GasProvided = hash([]byte("canonical registry credit "+token)), 1<<30
			result, runErr := meta.system.RunSmartContractCall(credit)
			require.NoError(t, runErr)
			require.Equal(t, vmcommon.Ok, result.ReturnCode, "token %s shard %d: %s", token, shard, result.ReturnMessage)
			if len(selectedCosts) == 1 {
				selectedCosts[0][uint32(shard)] = credit.GasProvided - result.GasRemaining
			}
		}
	}
	for _, s := range shards {
		require.NoError(t, s.handler.BeginExecution())
	}
	return final
}

func qualSP238HContinueFinal(t *testing.T, meta *qualSP225Node, owners *drwaMetaFinalityImport,
	shards []*qualSP222Shard, previous *qualSP238HFinal) *qualSP238HFinal {
	t.Helper()
	_, err := meta.user.Commit()
	require.NoError(t, err)
	owners.EndBlock(true)
	final := qualSP238HFinalize(t, meta.pcf.coreData.InternalMarshalizer(), previous.hash, shards,
		qualSP238HChainStart{previous.consumer.Nonce + 1, previous.consumerHash})
	qualSP238HBeginFinal(t, owners, meta.user, final)
	return final
}

// qualSP238HFinal is the finalisation of the three shards' committed states
// under the metachain, as canonical evidence needs it. CONSTRUCTED by the
// world: no consensus runs here. For each shard an executed header whose
// execution result carries the shard store's committed root, a carrying
// header with that result and its header proof (the node's proof verifier in
// these tests is a mock); one metachain block naming the three carrying
// headers and the three executed headers; two further metachain blocks; and
// the consuming metachain block.
type qualSP238HFinal struct {
	t                  *testing.T
	marshaller         marshal.Marshalizer
	hash               func([]byte) []byte
	executed, carrying [3][]byte
	proofs             [3][]byte
	roots              [3][]byte
	metas, metaProofs  [][]byte
	consumer           *block.MetaBlockV3
	consumerHash       []byte
}

type qualSP238HChainStart struct {
	nonce    uint64
	previous []byte
}

func qualSP238HFinalize(t *testing.T, marshaller marshal.Marshalizer, hash func([]byte) []byte,
	shards []*qualSP222Shard, selected ...qualSP238HChainStart) *qualSP238HFinal {
	t.Helper()
	start, previous := uint64(30), []byte(nil)
	if len(selected) != 0 {
		require.Len(t, selected, 1)
		start, previous = selected[0].nonce, selected[0].previous
		require.NotZero(t, start)
		require.NotEmpty(t, previous)
	}
	f := &qualSP238HFinal{t: t, marshaller: marshaller, hash: hash}
	encode := func(value interface{}) []byte {
		raw, err := marshaller.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	proof := func(h data.HeaderHandler, raw []byte) []byte {
		return encode(&block.HeaderProof{HeaderHash: hash(raw), HeaderShardId: h.GetShardID(), HeaderNonce: h.GetNonce(), HeaderRound: h.GetRound(),
			HeaderEpoch: h.GetEpoch(), IsStartOfEpoch: h.IsStartOfEpochBlock(), AggregatedSignature: []byte("unit proof oracle"),
			PubKeysBitmap: []byte{0xff, 0x03}})
	}
	// The synthetic source and carrying blocks must be in the admitted era
	// (joint activation at round 440). Preserve the original S/H/M/B ordering.
	first := &block.MetaBlockV3{Nonce: start, Round: start + 430, Epoch: 12, ChainID: []byte("unit-chain"), PrevHash: bytes.Clone(previous)}
	for i, s := range shards {
		root, err := s.store.Commit()
		require.NoError(t, err)
		require.NoError(t, s.handler.Committed())
		f.roots[i] = root
		executed := &block.HeaderV3{Nonce: 11, Round: 441, Epoch: 12, ShardID: uint32(i), ChainID: []byte("unit-chain")}
		f.executed[i] = encode(executed)
		origin := hash(f.executed[i])
		carrying := &block.HeaderV3{Nonce: 15, Round: 445, Epoch: 12, ShardID: uint32(i), ChainID: []byte("unit-chain"),
			ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: origin, HeaderNonce: 11,
				HeaderRound: 441, HeaderEpoch: 12, RootHash: root}}}}
		f.carrying[i] = encode(carrying)
		f.proofs[i] = proof(carrying, f.carrying[i])
		first.ShardInfoProposal = append(first.ShardInfoProposal, block.ShardDataProposal{HeaderHash: hash(f.carrying[i]), ShardID: uint32(i), Nonce: 15, Round: 445, Epoch: 12})
		first.ShardInfo = append(first.ShardInfo, block.ShardData{HeaderHash: origin, ShardID: uint32(i), Nonce: 11, Round: 441, Epoch: 12})
	}
	chain := []*block.MetaBlockV3{first, {Epoch: 12, ChainID: []byte("unit-chain")}, {Epoch: 12, ChainID: []byte("unit-chain")}}
	for i, m := range chain {
		if i > 0 {
			m.PrevHash = hash(f.metas[i-1])
			m.PrevRandSeed = bytes.Clone(chain[i-1].RandSeed)
			m.Nonce, m.Round = chain[i-1].Nonce+1, chain[i-1].Round+1
		}
		raw := encode(m)
		f.metas = append(f.metas, raw)
		f.metaProofs = append(f.metaProofs, proof(m, raw))
	}
	tip := chain[len(chain)-1]
	f.consumer = &block.MetaBlockV3{Nonce: tip.Nonce + 1, Round: tip.Round + 1, Epoch: tip.Epoch, TimestampMs: 1234567, ChainID: []byte("unit-chain"),
		PrevHash: hash(f.metas[len(f.metas)-1]), PrevRandSeed: bytes.Clone(tip.RandSeed)}
	f.consumerHash = hash(encode(f.consumer))
	return f
}

func qualSP238HBeginFinal(t *testing.T, owners *drwaMetaFinalityImport, store *state.AccountsDB, f *qualSP238HFinal) {
	t.Helper()
	for _, raw := range f.metas {
		meta := &block.MetaBlockV3{}
		require.NoError(t, f.marshaller.Unmarshal(meta, raw))
		require.NoError(t, owners.BeginBlock(meta, f.hash(raw)))
		_, err := store.Commit()
		require.NoError(t, err)
		owners.EndBlock(true)
	}
	require.NoError(t, owners.BeginBlock(f.consumer, f.consumerHash))
}

// evidence is the canonical evidence of one item of a shard's system account
// in the finalised state. PLANTED FORM: the frame is the one the node's
// convergence host decodes (process/drwa convergenceCanonicalHost.go,
// encodeConvergenceEvidence); no product code produces it, so the test
// builds it from that definition.
func (f *qualSP238HFinal) evidence(shard int, store *state.AccountsDB, key []byte) []byte {
	t := f.t
	t.Helper()
	main, err := store.GetTrie(f.roots[shard])
	require.NoError(t, err)
	accountProof, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	account, err := store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	dataTrie := account.(state.UserAccountHandler).DataTrie().(common.Trie)
	dataProof, _, err := dataTrie.GetProof(key)
	require.NoError(t, err)
	frame := func(fields ...[]byte) []byte {
		if len(fields) == 0 {
			return nil
		}
		raw, marshalErr := f.marshaller.Marshal(batch.New(fields...))
		require.NoError(t, marshalErr)
		return raw
	}
	raw, err := f.marshaller.Marshal(batch.New(f.executed[shard], f.carrying[shard], f.proofs[shard], frame(f.metas...), frame(f.metaProofs...),
		frame(accountProof...), frame(dataProof...)))
	require.NoError(t, err)
	return raw
}

// qualSP238HRegistered is what a registration leaves on the metachain for one
// token, hand-built here: the consumed bootstrap intent, the token's
// association, its Activation record and its bootstrap readiness phase.
type qualSP238HRegistered struct {
	intentID, digest, body, binding, phaseKey []byte
	// token is the registered token: the planting world's constant, or the
	// identifier the native contract gave a registration by transaction.
	token            []byte
	setBody, setHash []byte
	keys             []ed25519.PrivateKey
}

// qualSP238HRegister PLANTS those records in the product's formats. Each
// format is copied from its product writer:
//   - the authority set body and its hash: process/drwa/authoritySetVersion.go
//     L52-89 (decode);
//   - the intent body, its digest and identifier: registrationRecords.go
//     L156-193 (encodeBody), L238-251, L253-265 (identity);
//   - the intent record, the association and the Activation record:
//     registrationRecords.go (the registration's writes; read by
//     registeredToken, L399-427);
//   - the readiness transition: bootstrapReadiness.go L87-146;
//   - the phase's key, binding and record: convergenceRecords.go L114-157
//     (encode), L159-170 (value).
//
// No registration transaction runs in this world.
func qualSP238HRegister(t *testing.T, store *state.AccountsDB, marshaller marshal.Marshalizer, hash func([]byte) []byte, domain, token []byte) *qualSP238HRegistered {
	return qualSP238HRegisterFamily(t, store, marshaller, hash, domain, token, core.SemiFungibleESDT)
}

// qualSP238HFamilyOf is the family a world is built for: the one given, or
// the semi-fungible family the world was first written for.
func qualSP238HFamilyOf(families []string) string {
	if len(families) == 0 {
		return core.SemiFungibleESDT
	}
	return families[0]
}

// qualSP238HRegisterFamily is qualSP238HRegister for a token of the given
// family.
func qualSP238HRegisterFamily(t *testing.T, store *state.AccountsDB, marshaller marshal.Marshalizer, hash func([]byte) []byte, domain, token []byte,
	tokenFamily string, selectedNonce ...[]byte) *qualSP238HRegistered {
	t.Helper()
	frame := func(fields ...[]byte) []byte {
		raw, err := marshaller.Marshal(batch.New(fields...))
		require.NoError(t, err)
		return raw
	}
	u64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	r := &qualSP238HRegistered{}
	members := make([][]byte, 5)
	for i := range members {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(0x41 + i)}, ed25519.SeedSize))
		r.keys = append(r.keys, key)
		members[i] = key.Public().(ed25519.PublicKey)
	}
	issuer, owner, programme := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{0x11}, 32), []byte("programme")
	manager := drwa.ReservedManagerAddress()
	r.setBody = frame([]byte("DRWA/AUTHORITY_SET_VERSION/candidate1"), []byte("set-1"), u64(1), []byte("ED25519_M_OF_N"), u64(4), frame(members...),
		frame([]byte("PROGRAM_ADMINISTRATION"), owner, programme), nil, nil)
	r.setHash = hash(frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), r.setBody))
	family, profile, schema, network := []byte(tokenFamily), []byte("creation profile"), []byte("public schema profile"), []byte("network profile")
	decision := frame([]byte("scope"), issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), hash([]byte("version")), u64(5000000))
	nonce := []byte("nonce-1")
	if len(selectedNonce) == 1 {
		nonce = selectedNonce[0]
	}
	r.body = frame(domain, issuer, programme, nonce, family, profile, hash([]byte("name")), hash([]byte("ticker")), hash([]byte("property")), schema,
		decision, frame(r.setBody), frame(r.setHash), []byte("burn-and-retire"), network, u64(5000000))
	r.digest = hash(frame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), r.body))
	r.intentID = hash(frame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), domain, issuer, programme, nonce, r.digest))

	activation := frame(token, r.intentID, []byte("BootstrapDeny"))
	target := hash(frame(activation, family, profile, manager, []byte{1}))
	authorities := hash(frame([]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		frame([]byte("authority:PROGRAM_ADMINISTRATION"), []byte("set-1"), u64(1), r.setHash)))
	dependencies := hash(frame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, profile, schema, network))
	lineage := frame(domain, token, r.intentID, r.digest, []byte("CONSUMED"))
	predecessor := hash(frame(token, r.intentID, r.digest, r.body, manager))
	ids := [][]byte{{0, 0, 0, 0}, {0, 0, 0, 1}, {0, 0, 0, 2}}
	set := frame(ids...)
	r.binding = frame([]byte("BOOTSTRAP_READINESS"), r.intentID, r.digest, []byte("TYPE_PROFILE_READINESS"), token, u64(1), target, dependencies,
		hash(set), set, lineage, predecessor)
	r.phaseKey = append([]byte(core.ProtectedKeyPrefix+"DRWA@convergence@"),
		frame([]byte("BOOTSTRAP_READINESS"), r.intentID, []byte("TYPE_PROFILE_READINESS"), lineage)...)
	bitmap, acks := []byte{0}, frame(nil, nil, nil)
	phase := frame(r.binding, []byte("PENDING"), bitmap, acks, hash(frame(r.binding, bitmap, acks)))

	// The creator writes the associated registration records. The production
	// registration owner then writes member, ordinal entry and count in the
	// same native operation before any later driver can be reached.
	const countKey = core.ProtectedKeyPrefix + "DRWA@registry@count"
	before, err := store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	priorCount, _, err := before.(state.UserAccountHandler).RetrieveValue([]byte(countKey))
	require.NoError(t, err)
	require.Len(t, priorCount, 8)
	ordinal := binary.BigEndian.Uint64(priorCount)
	registration, boundary, err := drwa.NewRegistryRegistration(store,
		&testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: core.MetachainShardId}, 8)
	require.NoError(t, err)
	require.NoError(t, registration.RegisterToken(func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		account, loadErr := accounts.LoadAccount(core.SystemAccountAddress)
		if loadErr != nil {
			return nil, nil, loadErr
		}
		system := account.(state.UserAccountHandler)
		for key, value := range map[string][]byte{
			core.ProtectedKeyPrefix + "DRWA@registration@intent@" + string(r.intentID): frame(r.body, []byte("CONSUMED"), token),
			core.ProtectedKeyPrefix + "DRWA@registration@token@" + string(token):       frame(token, r.intentID, r.digest, r.body, manager),
			core.ProtectedKeyPrefix + "DRWA@registration@activation@" + string(token):  activation,
			string(r.phaseKey): phase,
		} {
			if saveErr := system.SaveKeyValue([]byte(key), value); saveErr != nil {
				return nil, nil, saveErr
			}
		}
		if saveErr := accounts.SaveAccount(system); saveErr != nil {
			return nil, nil, saveErr
		}
		return bytes.Clone(token), &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	registered, err := store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	read := func(key []byte) []byte {
		value, _, readErr := registered.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, readErr)
		return value
	}
	require.Equal(t, []byte{1}, read(append([]byte(core.ProtectedKeyPrefix+"DRWA@registry@member@"), token...)))
	require.Equal(t, token, read(binary.BigEndian.AppendUint64([]byte(core.ProtectedKeyPrefix+"DRWA@registry@entry@"), ordinal)))
	require.Equal(t, binary.BigEndian.AppendUint64(nil, ordinal+1), read([]byte(countKey)))
	return r
}

// qualSP238HRegisteredStore runs the real registry writer on a committed
// synthetic genesis before a factory-built driver can use the token.
func qualSP238HRegisteredStore(t *testing.T, store *state.AccountsDB, token string) *state.AccountsDB {
	t.Helper()
	hasher := blake2b.NewBlake2b()
	qualSP238HRegisterFamily(t, store, &marshal.GogoProtoMarshalizer{}, func(raw []byte) []byte {
		return hasher.Compute(string(raw))
	}, qualA77Identity(t).Domain(), []byte(token), core.SemiFungibleESDT)
	return store
}

// qualSP238HPlantBeforeDrivers runs the atomic registration writer in
// planted factory worlds before any driver call.
func qualSP238HPlantBeforeDrivers(t *testing.T, store *state.AccountsDB, marshaller marshal.Marshalizer,
	hash func([]byte) []byte, domain, token []byte, family string, selectedNonce ...[]byte) {
	t.Helper()
	qualSP238HRegisterFamily(t, store, marshaller, hash, domain, token, family, selectedNonce...)
	_, err := store.Commit()
	require.NoError(t, err)
}

// qualSP238HGenesis is qualSP225GenesisStore whose minimum also carries a
// closed list of governed action classes, so that the product's own genesis
// writer commits the list (process/drwa/initialProgrammeGenesis.go L94-100).
// SET DIRECTLY: no product code fills DRWAMinimumGenesis.ActionClasses (the
// sealed startup record does not carry it), so on a deployment a product node
// can start today the genesis commits no list and no token can be activated.
func qualSP238HGenesis(t *testing.T, supplied ...*state.AccountsDB) (*state.AccountsDB, []config.DRWAActionClass) {
	t.Helper()
	classes := []config.DRWAActionClass{{Name: "TEST_NETWORK_CLASS", SubjectKind: 4}, {Name: "TEST_ROOT_CLASS", SubjectKind: 3},
		{Name: "TEST_TOKEN_CLASS_A", SubjectKind: 1, TokenAffecting: true}, {Name: "TEST_TOKEN_CLASS_B", SubjectKind: 1, TokenAffecting: true}}
	db := integrationtests.CreateInMemoryShardAccountsDB()
	if len(supplied) != 0 && supplied[0] != nil {
		db = supplied[0]
	}
	limits := qualStageALimits()
	// Lane E, SP2-29 item 7 A: the genesis commits the three budget limits
	// and a node constructs its owners only with those; this genesis is made
	// with the three qualSP238HOwners starts its node with.
	limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 100, 1<<20, 50
	if len(supplied) != 0 && supplied[0] != nil {
		limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 128, 131072, 128
	}
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	evidence, err := drwa.DecodeInitialProgrammeEvidence(qualStageARaw(t), "synthetic", "pin", limits, marshaller, hasher)
	require.NoError(t, err)
	minimum := &config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 8, RegistryProofBytes: 1 << 20,
		ActionClasses: classes}
	stage, err := drwa.PrepareInitialProgrammeGenesis(db, []drwa.InitialProgrammeEvidence{evidence}, limits, minimum, marshaller, hasher, 0)
	require.NoError(t, err)
	require.NoError(t, stage())
	_, err = db.Commit()
	require.NoError(t, err)
	return db, classes
}

// qualSP238HDRWARefusal requires that output is a refusal by DRWA and not by
// the native contract: a user error (the native contract answers an unknown
// function with FunctionNotFound, another code) carrying the drivers' own
// message. Measured on 30 November: every driver and presenter refusal of
// this world's tests carries exactly this text (56 refusals in three tests).
func qualSP238HDRWARefusal(t *testing.T, output *vmcommon.VMOutput, msgAndArgs ...interface{}) {
	t.Helper()
	require.Equal(t, vmcommon.UserError, output.ReturnCode, msgAndArgs...)
	require.Equal(t, "DRWA registration driver operation refused", output.ReturnMessage, msgAndArgs...)
}
