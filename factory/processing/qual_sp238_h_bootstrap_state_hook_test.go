package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// The bootstrap-state call through the installed hook of an execution shard
// node on which DRWA is enforced, in a block whose header the hook
// evaluated (SP2-38). The token is a member by the metachain's delta, its
// native type item is the family's with burn-for-all clear, and one real
// admin leg was applied here by the installed destination; the call, as the
// metachain ESDT contract sends it, stores the authority material, writes
// both acknowledgement items and returns the documented data. Every frame
// and hash is the test's own.
func TestQualSP238BootstrapStateCallAppliedThroughTheHookOfAnEnforcedShardNode(t *testing.T) {
	n := qualSP238SShardNode(t, true)
	require.NoError(t, n.handler.BeginExecution())
	limits := &n.pcf.drwaInitialProgrammeStartup.Limits
	limits.FieldBytes, limits.RoleBytes, limits.Members = 512, 64, 5
	gate, adminEffects := drwaLocalDependencyGateOf(n.builtIns), drwaAdminEffectFunctionOf(n.builtIns)
	if _, err := n.builtIns.Get(drwa.BootstrapStateFunctionName); err != nil {
		require.NoError(t, n.pcf.installDRWABootstrapState(n.store, n.builtIns, adminEffects, gate))
	}
	identity := qualA77Identity(t)
	unit, err := n.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
		identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	// no fixture binding source: the product source installed by the factory decides

	token := []byte(qualSP222Fresh)
	delta := qualSP232Leg(n, nil)
	delta.Function, delta.Arguments = drwa.RegistryDeltaFunctionName, [][]byte{token, make([]byte, 8), make([]byte, 8)}
	_, err = n.hook.ProcessBuiltInFunction(delta)
	require.NoError(t, err)
	_, err = n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, n.handler.Committed())

	// The registration's two real readiness effects — the type effect and the
	// burn-normalisation effect — opened by the real readiness and
	// admin-effect owners over a metachain store of their own, under the
	// genesis binding (PREPARED_CEB, epoch 1), and applied here through the
	// hook. No test binding source is installed: the source the factory
	// installed on this shard node admits them.
	marshaller, hasher := n.pcf.coreData.InternalMarshalizer(), n.pcf.coreData.Hasher()
	metaStore := integrationtests.CreateInMemoryShardAccountsDB()
	system, err := metaStore.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	budgetKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@budget")
	// PLANTED as the product's genesis writes them (fixture completion,
	// owner decisions 115 and 117): the budget record and, beside it, the
	// second budget record - sixteen zero bytes - and the budget counting
	// both (2 records; their keys and values).
	exemptKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@exempt")
	budget := binary.BigEndian.AppendUint64(nil, 2)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(budgetKey)+32+len(exemptKey)+16))
	budget = binary.BigEndian.AppendUint64(budget, 4)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue(budgetKey, budget))
	require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue(exemptKey, make([]byte, 16)))
	require.NoError(t, metaStore.SaveAccount(system))
	_, err = metaStore.Commit()
	require.NoError(t, err)
	resources := drwa.RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 30, NewRecordsPerEpoch: 1000}
	funding, err := drwa.NewCarrierFunding(drwa.ArgsCarrierFunding{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Block: &qualSP232Block{}, Prices: &qualSP232Prices{}, Limits: resources, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := drwa.NewAdminEffects(drwa.ArgsAdminEffects{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Funding: funding, Block: &qualSP232Block{}, Evidence: &qualSP232Evidence{}, Limits: resources,
		RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	readiness, err := drwa.NewBurnForAllReadiness(drwa.ArgsBurnForAllReadiness{Accounts: metaStore, Marshaller: marshaller, Hasher: hasher,
		Domain: n.pcf.drwaDomain, Effects: effects, Funding: funding, Roles: &qualSP238NoBurnRole{}, Block: &qualSP232Block{},
		Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: resources, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	opened := &vmcommon.VMOutput{}
	_, err = readiness.Open(opened, drwa.BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
		Origin: hasher.Compute("registration"), Binding: "PREPARED_CEB", Epoch: 1}, 1<<30)
	require.NoError(t, err)
	transfers := opened.OutputAccounts[string(qualSP232System())].OutputTransfers
	require.Len(t, transfers, 2, "this shard's leg of the type effect and of the burn-normalisation effect")
	for i, transfer := range transfers {
		leg := qualSP222Call(t, qualSP232System(), transfer)
		leg.CurrentTxHash = []byte{'l', 'e', 'g', byte('a' + i)}
		result, legErr := n.hook.ProcessBuiltInFunction(leg)
		require.NoError(t, legErr, "leg %d is admitted by the shard's own binding source", i)
		require.Equal(t, vmcommon.Ok, result.ReturnCode, "leg %d", i)
	}
	_, err = n.store.Commit()
	require.NoError(t, err)
	effectIDs, err := readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, effectIDs, 2)
	var applied [][]byte
	for _, id := range effectIDs {
		key, value, appliedErr := adminEffects.AppliedLeg(id)
		require.NoError(t, appliedErr)
		applied = append(applied, key, value)
	}

	// The native type item of a fungible token, burn-for-all clear, as the
	// two legs left it.
	typeKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	typeItem := qualSP237Value(t, n, typeKey)
	require.Len(t, typeItem, 2)
	require.Zero(t, typeItem[0]&4, "burn-for-all clear")
	require.NotZero(t, typeItem[1], "typed by the real leg")

	// The call, framed here: one authority set of five members.
	frame := func(fields ...[]byte) []byte { return qualSP237Frame(t, n, fields...) }
	h := func(raw []byte) []byte { return hasher.Compute(string(raw)) }
	u64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	members := make([][]byte, 5)
	for i := range members {
		members[i] = bytes.Repeat([]byte{byte(0x31 + i)}, 32)
	}
	programme, manager := []byte("programme"), bytes.Repeat([]byte{0x22}, 32)
	body := frame([]byte("DRWA/AUTHORITY_SET_VERSION/candidate1"), []byte("set-1"), u64(1), []byte("ED25519_M_OF_N"), u64(4), frame(members...),
		frame([]byte("PROGRAM_ADMINISTRATION"), bytes.Repeat([]byte{0x11}, 32), programme), nil, nil)
	material := frame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body)
	authorities := h(frame([]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		frame([]byte("authority:PROGRAM_ADMINISTRATION"), []byte("set-1"), u64(1), h(material))))
	intentID, profile, family := h([]byte("intent")), []byte("profile"), []byte(core.FungibleESDT)
	// The authority/profile dependency commitment (owner decision 76): the
	// authority commitment with the intent's three profile values.
	schema, network := []byte("public schema profile"), []byte("network profile")
	dependencies := h(frame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, profile, schema, network))
	shards := n.pcf.bootstrapComponents.ShardCoordinator().NumberOfShards()
	ids := make([][]byte, shards)
	for shard := uint32(0); shard < shards; shard++ {
		ids[shard] = binary.BigEndian.AppendUint32(nil, shard)
	}
	target := h(frame(frame(token, intentID, []byte("BootstrapDeny")), family, profile, manager, []byte{1}))
	binding := frame([]byte("BOOTSTRAP_READINESS"), intentID, h([]byte("intent digest")), []byte("TYPE_PROFILE_READINESS"), token, u64(1), target,
		dependencies, h(frame(ids...)), frame(ids...), frame([]byte("lineage")), h([]byte("association")))
	call := func() *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: 500, CallType: vmData.AsynchronousCall, CurrentTxHash: []byte("bootstrap state result hash"),
			// DEFECTS item 80: the retained Destination entry last.
			Arguments: [][]byte{token, binding, intentID, family, profile, manager, effectIDs[0], effectIDs[1], schema, network, material,
				binary.BigEndian.AppendUint64(nil, qualSP280Entry)}},
			RecipientAddr: qualSP232System(), Function: drwa.BootstrapStateFunctionName}
	}

	// The block in execution, as the block processor installs it in the hook.
	_, end, err := qualSP224Evaluate(t, n.hook, qualSP224Header(0, 12, 440, 1234567))
	require.NoError(t, err, "the header's coordinates are DRWA-enabled on this node")
	defer end()

	ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), h(binding)...)
	stateKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@bootstrapStateAck@"), h(binding)...)
	require.Empty(t, qualSP237Value(t, n, ackKey))
	output, err := n.hook.ProcessBuiltInFunction(call())
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, [][]byte{[]byte("DRWABootstrapState"), token}, output.ReturnData)
	// DEFECTS item 80 (before: 500, all the gas given): the call keeps its
	// leg's entry, 40 of the 500.
	require.Equal(t, uint64(500)-qualSP280Entry, output.GasRemaining)
	shard := binary.BigEndian.AppendUint32(nil, 0)
	require.Equal(t, h(frame(binding, shard)), qualSP237Value(t, n, ackKey), "SP2-23's item")
	memberKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@membership@"), token...)
	require.Equal(t, h(frame([]byte("DRWA/BOOTSTRAP_STATE_ACK/experimental1"), binding, shard, h(frame(typeKey, typeItem)), []byte{0},
		h(frame(applied...)), h(frame(memberKey, []byte{1})), dependencies)), qualSP237Value(t, n, stateKey),
		"the shard's commitment to its local state")
	root, err := n.store.Commit()
	require.NoError(t, err)

	// The same call again writes nothing; a user transaction naming it, and
	// the call for a token whose burn-for-all flag is set, are refused.
	again, err := n.hook.ProcessBuiltInFunction(call())
	require.NoError(t, err)
	require.Equal(t, output.ReturnData, again.ReturnData)
	after, err := n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, after)
	user := call()
	user.CallerAddr, user.CallType = bytes.Clone(n.sender), vmData.DirectCall
	_, err = n.hook.ProcessBuiltInFunction(user)
	require.Error(t, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, "an ordinary denial, not the fatal class")
	require.Zero(t, n.store.JournalLen())

	// The activation of the token, as the metachain replicates it after its
	// activation: the Activation record, the genesis CEB body (pinning the
	// authority set this shard holds from the bootstrap state) and the
	// material of the body's manifest/profile. Through the same hook the
	// shard stores the five kinds of record.
	installed, err := n.builtIns.Get(drwa.ActivationStateFunctionName)
	require.NoError(t, err, "the two calls are installed together")
	require.NotNil(t, installed)
	epoch := u64(1)
	manifest := []byte("the manifest of that CEB")
	bundle := h(frame([]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"),
		frame([]byte("authority:PROGRAM_ADMINISTRATION"), []byte("set-1"), u64(1), h(material))))
	supply := frame([]byte("SINGLE_ORIGIN_LOCAL_ROLE_ONLY"), bytes.Repeat([]byte{7}, 32), make([]byte, 4), nil, nil,
		[]byte("PROGRAM_CONTROLLED_ONLY"), []byte{1}, []byte("supply-set"))
	body2 := frame([]byte("DRWA/CEB/experimental1"), epoch, programme, token, []byte{0, 0, 0, 0}, []byte("TOKEN_ID_WIDE"), nil, nil, supply,
		nil, nil, nil, nil, nil, frame(frame([]byte("PROGRAM_ADMINISTRATION"), []byte("set-1"), u64(1), h(material))), bundle, nil,
		[]byte("TERMINAL_SAFE_V1"), h([]byte("admin state")), nil, []byte("burn-and-retire"), nil, h([]byte("terminal semantics")), nil,
		frame([]byte("manifest"), u64(1), h(manifest)), nil, nil)
	record := frame(token, intentID, []byte("Active"), h([]byte("the completed phase's commitment")))
	activation := func() *vmcommon.ContractCallInput {
		return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			GasProvided: 600, CallType: vmData.AsynchronousCall, CurrentTxHash: []byte("activation state result hash"),
			// DEFECTS item 80: the retained Destination entry last.
			Arguments: [][]byte{token, binding, record, body2, manifest, binary.BigEndian.AppendUint64(nil, qualSP280Entry)}},
			RecipientAddr: qualSP232System(), Function: drwa.ActivationStateFunctionName}
	}
	replicaKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@registration@activation@"), token...)
	require.Empty(t, qualSP237Value(t, n, replicaKey))
	activated, err := n.hook.ProcessBuiltInFunction(activation())
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, activated.ReturnCode)
	require.Equal(t, [][]byte{[]byte("DRWAActivationState"), token}, activated.ReturnData)
	// DEFECTS item 80 (before: 600, all the gas given): the call keeps its
	// leg's entry, 40 of the 600.
	require.Equal(t, uint64(600)-qualSP280Entry, activated.GasRemaining)
	require.Equal(t, record, qualSP237Value(t, n, replicaKey), "the Activation record replica")
	require.Equal(t, body2, qualSP237Value(t, n, append([]byte(qualSP226BodyPrefix), frame(token, epoch)...)), "the genesis CEB body")
	require.Equal(t, frame(epoch, h(body2)), qualSP237Value(t, n, append([]byte(qualSP237PointerPrefix), frame(token)...)), "the current pointer")
	require.Equal(t, frame(token, epoch, []byte("SETUP")), qualSP237Value(t, n, append([]byte(qualSP237LifecyclePrefix), frame(token)...)),
		"the first lifecycle record")
	require.Equal(t, manifest, qualSP237Value(t, n, append([]byte(qualSP226MaterialPrefix), frame([]byte("manifest-profile"), []byte("manifest"), u64(1))...)),
		"the manifest/profile material")
	root, err = n.store.Commit()
	require.NoError(t, err)
	repeated, err := n.hook.ProcessBuiltInFunction(activation())
	require.NoError(t, err)
	require.Equal(t, activated.ReturnData, repeated.ReturnData)
	after, err = n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, after, "the same call again writes nothing")
	user = activation()
	user.CallerAddr, user.CallType = bytes.Clone(n.sender), vmData.DirectCall
	_, err = n.hook.ProcessBuiltInFunction(user)
	require.Error(t, err)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution, "an ordinary denial, not the fatal class")
	require.Zero(t, n.store.JournalLen())
}
