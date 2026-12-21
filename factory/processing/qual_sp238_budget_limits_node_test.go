package processing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	processMocks "github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// Owner decision of 27 November 2026 (SP2-29 item 7 A): "commit them in state
// at genesis and compare at each owner's construction". Two metachain nodes
// over one genesis: the node started with the limits the genesis committed
// constructs all its owners (Lane T's fully installed node: the control); a
// node started with any other of the three limits constructs none - every
// factory site that hands the limits to an owner refuses, each reached on its
// own - and so does a node whose state holds no committed limits at all.
func TestQualSP238ANodeWithOtherBudgetLimitsThanItsGenesisConstructsNoOwner(t *testing.T) {
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	node := qualLanetP43MetaNode(t, true)
	require.NotNil(t, node.owner, "the control: every owner constructed and installed")
	committed, err := drwa.CommittedBudgetLimits(node.user)
	require.NoError(t, err)
	require.Equal(t, drwa.RegistrationResourceLimits{Records: records, RetainedBytes: retainedBytes, NewRecordsPerEpoch: newRecordsPerEpoch}, committed)
	finality, err := node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err, "the same limits construct the import owner's owners again")

	sites := func(label string, pcf *processComponentsFactory, accounts state.AccountsAdapter, importErr error) {
		_, siteErr := pcf.drwaBudgetLimits(accounts)
		require.ErrorIs(t, siteErr, drwa.ErrBudgetLimits, "%s: the accessor", label)
		// The convergence host, the carrier funding and the admin effects.
		owner, siteErr := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
		require.ErrorIs(t, siteErr, importErr, "%s: the import owner's owners", label)
		require.Nil(t, owner, label)
		effects, siteErr := pcf.newDRWARegistrationEffects(accounts, nil, nil, nil)
		require.ErrorIs(t, siteErr, drwa.ErrBudgetLimits, "%s: the registration effects owner", label)
		require.Nil(t, effects, label)
		readiness, bound, siteErr := pcf.newDRWABurnReadiness(accounts, nil, nil, nil, nil)
		require.ErrorIs(t, siteErr, drwa.ErrBudgetLimits, "%s: the burn readiness owner", label)
		require.Nil(t, readiness, label)
		require.Nil(t, bound, label)
		if accounts == pcf.state.AccountsAdapter() {
			ingress, ingressErr := pcf.newDRWARegistrationIngress()
			require.ErrorIs(t, ingressErr, drwa.ErrBudgetLimits, "%s: the registration ingress", label)
			require.Nil(t, ingress, label)
			require.ErrorIs(t, pcf.installDRWAProgrammeAuthorityInstallation(finality), drwa.ErrBudgetLimits, "%s: the authority installation", label)
		}
	}
	require.Equal(t, state.AccountsAdapter(node.user), node.pcf.state.AccountsAdapter(), "the node's own accounts")
	original := *node.pcf.drwaInitialProgrammeStartup
	for label, change := range map[string]func(l *config.DRWAInitialProgrammeLimits){
		"one more retained record":   func(l *config.DRWAInitialProgrammeLimits) { l.Records++ },
		"one retained record fewer":  func(l *config.DRWAInitialProgrammeLimits) { l.Records-- },
		"one more retained byte":     func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes++ },
		"one retained byte fewer":    func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes-- },
		"one more record per epoch":  func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch++ },
		"one record per epoch fewer": func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch-- },
	} {
		startup := original
		change(&startup.Limits)
		node.pcf.drwaInitialProgrammeStartup = &startup
		sites(label, node.pcf, node.user, drwa.ErrBudgetLimits)
	}
	node.pcf.drwaInitialProgrammeStartup = &original
	_, err = node.pcf.drwaBudgetLimits(node.user)
	require.NoError(t, err, "the committed limits again")

	// A state that holds no committed limits (no genesis of this decision):
	// a refusal for the very limits the node is started with, never zero.
	empty := integrationtests.CreateInMemoryShardAccountsDB()
	// Lane J2: this case genuinely needs a second store (a state without the
	// record), which is not the store of the node's one time source. The
	// import owner over it is therefore refused by the store-mismatch guard
	// (BindNativeInitialCheckpointExtension, ErrFinalityImport) before its
	// budget limits are reached; the other owners keep ErrBudgetLimits. In
	// production both are pcf.state.AccountsAdapter() (blockProcessorCreator.go
	// :267, :659, :1286).
	sites("a state without the record", node.pcf, empty, drwa.ErrFinalityImport)
	require.ErrorIs(t, (*processComponentsFactory)(nil).drwaBudgetLimitsError(), drwa.ErrBudgetLimits)
	// Found by the mutation self-audit (block 1, M2): a factory that is not
	// a DRWA deployment's (no startup record) has no limits to hand on.
	require.ErrorIs(t, (&processComponentsFactory{}).drwaBudgetLimitsError(), drwa.ErrBudgetLimits)
}

// drwaBudgetLimitsError is the accessor's answer on a factory that is not a
// DRWA deployment's.
func (pcf *processComponentsFactory) drwaBudgetLimitsError() error {
	_, err := pcf.drwaBudgetLimits(nil)
	return err
}

// Owner decision 79, answer 1 ("a and b together"), the half that is
// unchanged: (b) on a persisted restart the accounts are positioned on a root
// only after the owners are constructed, so at CONSTRUCTION the accessor
// reads nothing from state and refuses nothing - not for a state without the
// record, not for a state that committed other limits - and the limits it
// hands on are the persisted startup record's. Before the answer this test
// pinned that as the whole of a restart's behaviour (the open point); the
// comparison with the committed record is now made at the first executed
// block (the next test).
func TestQualSP238APersistedRestartConstructsItsOwnersFromTheStartupRecord(t *testing.T) {
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	node := qualLanetP43MetaNode(t, true)
	startup := *node.pcf.drwaInitialProgrammeStartup
	startup.Persisted = true
	startup.Limits.Records, startup.Limits.RetainedBytes, startup.Limits.NewRecordsPerEpoch = records+1, retainedBytes+1, newRecordsPerEpoch+1
	node.pcf.drwaInitialProgrammeStartup = &startup
	want := drwa.RegistrationResourceLimits{Records: records + 1, RetainedBytes: retainedBytes + 1, NewRecordsPerEpoch: newRecordsPerEpoch + 1}

	// Over the state that committed other limits; over a state with none;
	// over no accounts at all: nothing is read.
	for label, accounts := range map[string]state.AccountsAdapter{
		"a state that committed other limits": node.user,
		"a state without the record":          integrationtests.CreateInMemoryShardAccountsDB(),
		"accounts that refuse every read":     qualSP238RefusingAccounts(t),
	} {
		limits, err := node.pcf.drwaBudgetLimits(accounts)
		require.NoError(t, err, label)
		require.Equal(t, want, limits, label)
	}
	// Lane J2: the owner is built over the node's own store, the store of its
	// one time source, as production does (blockProcessorCreator.go :267, :659,
	// :1286). That store committed other limits than the startup record's, so
	// construction still reads nothing from state.
	owner, err := node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err, "the import owner's owners are constructed on a restart as before")
	require.NotNil(t, owner)
}

// Lane J2: an import owner over a store other than the store of the node's
// one time source is refused at construction (fail closed): the per-block
// INITIAL checkpoint extension could not run on it.
func TestQualClaudeJ2StoreMismatchRefusesConstruction(t *testing.T) {
	node := qualLanetP43MetaNode(t, true)
	startup := *node.pcf.drwaInitialProgrammeStartup
	startup.Persisted = true // construction reads no committed limits
	node.pcf.drwaInitialProgrammeStartup = &startup
	owner, err := node.pcf.newDRWAFinalityImport(integrationtests.CreateInMemoryShardAccountsDB(), &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, owner)
	owner, err = node.pcf.newDRWAFinalityImport(node.user, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err, "the same store constructs")
	require.NotNil(t, owner)
}

// qualSP238RestartedMeta is a metachain node of a deployment built by the
// production factory over a state it did not create - a persisted restart:
// the startup record says Persisted and carries the node's limits (change may
// alter them), and the processing VM with its classification owner is
// constructed as blockProcessorCreator constructs it.
func qualSP238RestartedMeta(t *testing.T, user *state.AccountsDB, change func(l *config.DRWAInitialProgrammeLimits)) (*qualSP225Node, error) {
	t.Helper()
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, true, user, peer)
	pcf.drwaNativeValidationSource = &nativeValidation.NativeValidationSource{
		ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), ArgsParser: smartContract.NewArgumentParser(),
		EnableEpochsHandler: qualSP225Flags(), ChainID: "inert-chain",
	}
	startup := *pcf.drwaInitialProgrammeStartup
	startup.Persisted = true
	if change != nil {
		change(&startup.Limits)
	}
	pcf.drwaInitialProgrammeStartup = &startup
	enabledAt, err := pcf.drwaHeaderTimeEnabledAt()
	require.NoError(t, err)
	factory, container, owner, err := pcf.createProcessingVMMeta(vmBuiltins.NewBuiltInFunctionContainer(),
		&testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{}, &testscommon.EpochStartTriggerStub{}, enabledAt)
	if err != nil {
		return nil, err
	}
	hook := factory.BlockChainHookImpl().(*hooks.BlockChainHookImpl)
	t.Cleanup(func() { _ = hook.Close() })
	system, err := container.Get(processFactory.SystemVirtualMachine)
	require.NoError(t, err)
	require.NoError(t, hook.SetCurrentHeader(&block.MetaBlock{Epoch: 12, Round: 440, Nonce: 5}))
	return &qualSP225Node{pcf: pcf, user: user, peer: peer, factory: factory, system: system, hook: hook, owner: owner}, nil
}

// Owner decision 79, answer 1, the new half: (a) the node's limits are
// compared with the record its state committed at genesis at the node's
// FIRST EXECUTED BLOCK - the classification owner's BeginExecution, which the
// block processor calls before the first native effect of every block.
//
// A restarted node whose startup record carries the committed limits begins
// its blocks (control). A restarted node with any one of the three limits
// different is CONSTRUCTED - (b) reads no state - and then begins no block:
// every BeginExecution is refused with the lease's execution error and the
// budget-limits cause, at the first block and at every later one, and nothing
// is ordinary on it. The same for a state that holds no committed record,
// and for a state that committed other limits than an unchanged node's.
func TestQualSP238ARestartedNodeComparesItsLimitsWithTheCommittedRecordAtItsFirstBlock(t *testing.T) {
	control, err := qualSP238RestartedMeta(t, qualSP225GenesisStore(t, qualSP225Regulated), nil)
	require.NoError(t, err)
	require.NoError(t, control.owner.BeginExecution(), "control: the committed limits")
	require.NoError(t, control.owner.BeginExecution(), "and every later block")
	output, err := control.system.RunSmartContractCall(qualSP225PublicCall("pause", qualSP225Ordinary))
	require.NoError(t, err)
	require.NotNil(t, output, "control: an ordinary token's call is answered by the native contract")

	refused := func(label string, node *qualSP225Node) {
		t.Helper()
		for block := 1; block <= 3; block++ {
			beginErr := node.owner.BeginExecution()
			require.ErrorIs(t, beginErr, vm.ErrDRWAExecution, "%s, block %d", label, block)
			require.ErrorIs(t, beginErr, drwa.ErrBudgetLimits, "%s, block %d", label, block)
		}
		refusedOutput, callErr := node.system.RunSmartContractCall(qualSP225PublicCall("pause", qualSP225Ordinary))
		require.ErrorIs(t, callErr, vm.ErrDRWAExecution, "%s: nothing is ordinary on a node that began no block", label)
		require.Nil(t, refusedOutput, label)
	}
	for label, change := range map[string]func(l *config.DRWAInitialProgrammeLimits){
		"one more retained record":   func(l *config.DRWAInitialProgrammeLimits) { l.Records++ },
		"one retained record fewer":  func(l *config.DRWAInitialProgrammeLimits) { l.Records-- },
		"one more retained byte":     func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes++ },
		"one retained byte fewer":    func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes-- },
		"one more record per epoch":  func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch++ },
		"one record per epoch fewer": func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch-- },
	} {
		node, buildErr := qualSP238RestartedMeta(t, qualSP225GenesisStore(t, qualSP225Regulated), change)
		require.NoError(t, buildErr, "%s: constructed - construction reads no state on a restart", label)
		refused(label, node)
	}
	records, retainedBytes, newRecordsPerEpoch := qualSP225NodeBudget()
	other, err := qualSP238RestartedMeta(t, qualSP225GenesisStoreBudget(t, records, retainedBytes, newRecordsPerEpoch+7, qualSP225Regulated), nil)
	require.NoError(t, err)
	refused("a state that committed other limits than the node's", other)
	empty, err := qualSP238RestartedMeta(t, integrationtests.CreateInMemoryShardAccountsDB(), nil)
	require.NoError(t, err)
	refused("a state without the record", empty)

	// A startup record with a limit of zero constructs no classification
	// owner: an absent limit is never "no limit".
	for label, change := range map[string]func(l *config.DRWAInitialProgrammeLimits){
		"no retained records":  func(l *config.DRWAInitialProgrammeLimits) { l.Records = 0 },
		"no retained bytes":    func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes = 0 },
		"no records per epoch": func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch = 0 },
	} {
		node, buildErr := qualSP238RestartedMeta(t, qualSP225GenesisStore(t, qualSP225Regulated), change)
		require.ErrorIs(t, buildErr, drwa.ErrBudgetLimits, label)
		require.Nil(t, node, label)
	}
	require.ErrorIs(t, (*processComponentsFactory)(nil).bindDRWAFirstBlockBudgetLimits(control.owner), drwa.ErrBudgetLimits)
	require.ErrorIs(t, (&processComponentsFactory{}).bindDRWAFirstBlockBudgetLimits(control.owner), drwa.ErrBudgetLimits)
	require.ErrorIs(t, control.pcf.bindDRWAFirstBlockBudgetLimits(nil), drwa.ErrBudgetLimits)
	require.ErrorIs(t, control.pcf.bindDRWAFirstBlockBudgetLimits(control.owner), drwa.ErrBudgetLimits, "installed once")
}

// Structural guard over the product source of THIS PACKAGE ONLY
// (factory/processing): the three budget limits reach an owner through
// drwaBudgetLimits only. A later factory file that names one of them, or
// builds the limits value itself, fails here. It is a lexical guard: it does
// not see another package constructing an owner, nor the owners that inherit
// their limits from an installed owner's arguments (the registration
// ingress's, for the setup operations, the activation, the withdrawal, the
// cancellation and the admission service).
func TestQualSP238OnlyTheAccessorHandsTheBudgetLimitsToAnOwner(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "drwaBudgetLimits.go" {
			continue
		}
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		source := string(raw)
		checked++
		for _, forbidden := range []string{"NewRecordsPerEpoch", "RetainedBytes", "RegistrationResourceLimits{", ".Limits.Records", "limits.Records"} {
			require.NotContains(t, source, forbidden, "%s names the budget limits outside the accessor", file)
		}
	}
	require.GreaterOrEqual(t, checked, 20, "every product file of the package but the accessor")
	accessor, err := os.ReadFile("drwaBudgetLimits.go")
	require.NoError(t, err)
	require.Contains(t, string(accessor), "drwa.CheckCommittedBudgetLimits(accounts, limits)")
}
