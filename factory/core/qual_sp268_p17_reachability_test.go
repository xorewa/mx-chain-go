package core

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-68 (Plan L435/L576; Part A L6357-6365 item 17; Security and
// Qualification Specification P17): the complete generated plus curated
// reachability inventory and its unclassified-entry sentinel.
//
// Every generated layer (qual_sp268_p17_reachability_gen_test.go) must equal
// its curated classification below, key for key. A new entry point in
// production source - a new System-SC dispatch label, a loaded built-in, a
// system-contract effect call, a VM entry, a wasm-VM built-in call, a
// transaction-type case, an API endpoint, a DRWA-named built-in or a DRWA
// metachain endpoint - has no classification and fails the run until it is
// reviewed. The two layers T10 generated first (system_sc_dispatch,
// builtin_factory) keep their reviewed inventory_01 classification.
// Curated routes that a generator cannot enumerate are pinned by an anchor
// function that must exist in source. Each row names the test that evidences
// its classification; that test must exist.
//
// Classes:
//   CLASSIFIED_DISPATCH   enters a classified choke point (BlockChainHookImpl
//                         admission, or executeDRWASystemCall on the system VM)
//                         before any token effect
//   DESTINATION_ADMISSION the effect is an output whose destination executes it
//                         through a classified choke point
//   WRAPPER               a relayed/guarded wrapper; the inner transaction
//                         re-enters its own route
//   PROTECTED_*           DRWA-owned entry: lease, driver, callback, reserved
//                         name, self-authenticating built-in, original route
//   QUERY / SIMULATION    executes over the API hook with the DRWA query
//                         classification; nothing is committed
//   RAW_SUBMISSION        hands a transaction to the interceptors only
//   READ_ONLY / NO_TOKEN_* cannot reach token or DRWA state
// plus inventory_01's GATE / PROTECTED_ADMIN / DENY / READ_ONLY / OUT_OF_SCOPE.

type qualSP268Row struct {
	Layer string `json:"layer"`
	Key   string `json:"key"`
	Class string `json:"class"`
	Basis string `json:"basis"`
	Test  string `json:"test"`
}

var qualSP268Classes = map[string]bool{
	"CLASSIFIED_DISPATCH": true, "DESTINATION_ADMISSION": true, "WRAPPER": true, "PROTECTED_LEASE": true,
	"DRWA_DRIVER": true, "PROTECTED_CALLBACK": true, "PROTECTED_RESERVED": true, "PROTECTED_SELF_AUTH": true,
	"PROTECTED_ORIGINAL": true, "PROTECTED_GUARD": true, "QUERY": true, "SIMULATION": true, "RAW_SUBMISSION": true,
	"READ_ONLY": true, "NO_TOKEN_EFFECT": true, "NO_TOKEN_DISPATCH": true,
	// inventory_01 (T10) classes
	"GATE": true, "PROTECTED_ADMIN": true, "DENY": true, "OUT_OF_SCOPE": true,
}

type qualSP268Generator struct {
	layer    string
	generate func(*qualSP268Source) ([]string, error)
}

var qualSP268Generators = []qualSP268Generator{
	{"system_sc_dispatch", qualSP268SystemDispatch},
	{"builtin_factory", qualSP268LoadedBuiltins},
	{"system_contracts", qualSP268SystemContracts},
	{"system_sc_effects", qualSP268SystemEffects},
	{"vm_entry_sites", qualSP268VMEntries},
	{"wasm_vm_builtin_sites", qualSP268WasmBuiltinSites},
	{"tx_type_routes", qualSP268TxTypeRoutes},
	{"api_routes", qualSP268APIRoutes},
	{"drwa_named_builtins", qualSP268DRWANamedBuiltins},
	{"drwa_meta_endpoints", qualSP268DRWAMetaEndpoints},
}

// Curated routes no generator enumerates: the anchor (file:function) must
// exist in production source.
var qualSP268CuratedRoutes = []qualSP268Row{
	{"curated_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction", "WRAPPER",
		"relayed v3 (RelayerAddr) and guarded (GuardianAddr) transactions are fields of the same transaction: after the native relayer/guardian checks the inner call takes the same txType route",
		"integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"curated_routes", "process/transaction/drwaOriginalValidation.go:*txProcessor.processDRWAOriginal", "PROTECTED_ORIGINAL",
		"selected only when the installed native owner selects the original (SelectDRWADirectHolderOriginal); refuses on unavailable current state",
		"process/drwa:TestQualF4SP244GuardedRelayedOriginalRefusesUnavailableCurrent"},
	{"curated_routes", "process/transaction/drwaOriginalValidation.go:*txProcessor.processDRWAHolderDecisionOriginal", "PROTECTED_ORIGINAL",
		"selected only when the installed native owner selects the holder decision original (SelectDRWAHolderDecisionOriginal)",
		"process/drwa:TestQualF4SP244GuardedRelayedOriginalRefusesUnavailableCurrent"},
	{"curated_routes", "process/smartContract/hooks/blockChainHook.go:*BlockChainHookImpl.SaveNFTMetaDataToSystemAccount", "PROTECTED_GUARD",
		"the one native token-state write outside the built-in dispatch: checkDRWAMetaDataSave refuses it while DRWA is enforced in any configuration where it would write",
		"factory/core:TestQualSP225TokenEffectCallSitesAreClosed"},
	{"curated_routes", "vm/systemSmartContracts/drwaPublicCall.go:*vmContext.WithDRWAAccountDeletion", "PROTECTED_GUARD",
		"account deletion by the system VM: a protected account is refused (ErrNotAllowedToWriteUnderProtectedKey) under the classifier's protection",
		"factory/core:TestQualSP225TokenEffectCallSitesAreClosed"},
	{"curated_routes", "process/smartContract/processorV2/processV2.go:*scProcessor.createVMInputWithAsyncCallBackAfterBuiltIn", "CLASSIFIED_DISPATCH",
		"async callback after a built-in: the callback executes in the VM; any built-in it calls passes BlockChainHookImpl admission",
		"integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"curated_routes", "process/smartContract/hooks/blockChainHook.go:*BlockChainHookImpl.ProcessBuiltInFunction", "CLASSIFIED_DISPATCH",
		"the shard and metachain built-in choke point: admitDRWABuiltIn after the lookup and before accounts, counters, the native function and saves; an unknown built-in in the container is a node-level refusal",
		"factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
}

// qualSP268AllCurated is the inventory with the SP2-68 I2 behavioural
// evidence applied: a row with an executing behavioural test names that test
// (qualSP268I2BehaviouralEvidence); every other row keeps its reference.
func qualSP268AllCurated(t *testing.T) []qualSP268Row {
	t.Helper()
	rows := qualSP268AllCuratedBase(t)
	index := qualSP268I2EvidenceIndex()
	for i := range rows {
		if evidence, found := index[rows[i].Layer+"|"+rows[i].Key]; found && evidence.origin != qualSP268I2None {
			rows[i].Test = evidence.tests[0]
		}
	}
	return rows
}

func qualSP268AllCuratedBase(t *testing.T) []qualSP268Row {
	t.Helper()
	rows := append([]qualSP268Row(nil), qualSP268Curated...)
	rows = append(rows, qualSP268CuratedRoutes...)
	for _, row := range qualP17Rows(t) {
		layer := map[string]string{"system_sc_dispatch": "system_sc_dispatch", "builtin_factory": "builtin_factory"}[row.Layer]
		rows = append(rows, qualSP268Row{layer, row.Expression, row.Class, row.Disposition, "factory/core:" + row.Test})
	}
	return rows
}

// qualSP268Compare returns an error naming every generated key without a
// classification and every classification without a generated key.
func qualSP268Compare(layer string, generated []string, rows []qualSP268Row) error {
	if pin, ok := qualSP268InventoryOccurrencePins[layer]; ok {
		return qualSP268ComparePinnedOccurrences(layer, generated, rows, pin)
	}
	for _, generator := range qualSP268Generators {
		if generator.layer == layer {
			return fmt.Errorf("%s: missing generated layer occurrence pin", layer)
		}
	}
	return qualSP268CompareOccurrences(layer, generated, rows, nil)
}

// Each classified identity has one occurrence unless its exact multiplicity
// is explicitly pinned. The generated input must preserve multiplicity.
func qualSP268CompareOccurrences(layer string, generated []string, rows []qualSP268Row, pins map[string]int) error {
	curated := make(map[string]int)
	for _, row := range rows {
		if row.Layer == layer {
			count := 1
			if pinned, exists := pins[row.Key]; exists {
				if pinned < 1 {
					return fmt.Errorf("%s: invalid occurrence count", layer)
				}
				count = pinned
			}
			if _, exists := curated[row.Key]; exists {
				return fmt.Errorf("%s: duplicate classification", layer)
			}
			curated[row.Key] = count
		}
	}
	for key := range pins {
		if _, exists := curated[key]; !exists {
			return fmt.Errorf("%s: occurrence pin without classification", layer)
		}
	}
	var unclassified, stale []string
	seen := make(map[string]int)
	for _, key := range generated {
		seen[key]++
		if _, exists := curated[key]; !exists {
			unclassified = append(unclassified, key)
		}
	}
	mismatches := 0
	for key, count := range curated {
		if seen[key] == 0 {
			stale = append(stale, key)
		} else if seen[key] != count {
			mismatches++
		}
	}
	sort.Strings(stale)
	if len(unclassified) != 0 {
		return fmt.Errorf("%s: unclassified entry [%s]", layer, strings.Join(unclassified, ", "))
	}
	if len(stale) != 0 {
		return fmt.Errorf("%s: classified entry no longer generated [%s]", layer, strings.Join(stale, ", "))
	}
	if mismatches != 0 {
		return fmt.Errorf("%s: occurrence count mismatch for %d classified identities", layer, mismatches)
	}
	return nil
}

var qualSP268TestNames = map[string]map[string]bool{}

func qualSP268TestExists(t *testing.T, reference string) bool {
	t.Helper()
	parts := strings.SplitN(reference, ":", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[1], "Test") {
		return false
	}
	names, cached := qualSP268TestNames[parts[0]]
	if !cached {
		names = make(map[string]bool)
		files, err := filepath.Glob(filepath.Join("..", "..", parts[0], "*_test.go"))
		require.NoError(t, err)
		for _, file := range files {
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			require.NoError(t, err)
			for _, declaration := range parsed.Decls {
				if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Recv == nil {
					names[fn.Name.Name] = true
				}
			}
		}
		qualSP268TestNames[parts[0]] = names
	}
	return names[parts[1]]
}

func qualSP268AnchorExists(t *testing.T, anchor string) bool {
	t.Helper()
	parts := strings.SplitN(anchor, ":", 2)
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", parts[0]), nil, 0)
	if err != nil {
		return false
	}
	for _, declaration := range file.Decls {
		if fn, ok := declaration.(*ast.FuncDecl); ok && qualSP268FuncName(fn) == parts[1] {
			return true
		}
	}
	return false
}

func TestQualSP268ReachabilityInventory(t *testing.T) {
	source := newQualSP268Source()
	rows := qualSP268AllCurated(t)
	keys := make(map[string]bool)
	for _, row := range rows {
		id := row.Layer + "|" + row.Key
		require.False(t, keys[id], "duplicate classification %s", id)
		keys[id] = true
		require.True(t, qualSP268Classes[row.Class], "unknown class %q for %s", row.Class, id)
		require.NotEmpty(t, row.Basis, id)
		require.True(t, qualSP268TestExists(t, row.Test), "%s names a test that does not exist: %s", id, row.Test)
		if row.Layer == "curated_routes" {
			require.True(t, qualSP268AnchorExists(t, row.Key), "curated anchor missing: %s", row.Key)
		}
	}
	var pinnedLayers []string
	for _, generator := range qualSP268Generators {
		pinnedLayers = append(pinnedLayers, generator.layer)
	}
	require.NoError(t, qualSP268CheckOccurrencePinLayers(pinnedLayers, qualSP268InventoryOccurrencePins))
	var curatedIdentities []string
	for _, row := range qualSP268CuratedRoutes {
		curatedIdentities = append(curatedIdentities, row.Key)
	}
	require.NoError(t, qualSP268ComparePinnedOccurrences("curated_routes", curatedIdentities, rows, qualSP268CuratedOccurrencePin))
	generatedTotal, generatedOccurrences := 0, 0
	for _, generator := range qualSP268Generators {
		generated, err := generator.generate(source)
		require.NoError(t, err, generator.layer)
		require.NotEmpty(t, generated, generator.layer)
		require.NoError(t, qualSP268Compare(generator.layer, generated, rows))
		generatedTotal += qualSP268OccurrenceSnapshot(generated).distinct
		generatedOccurrences += len(generated)
	}

	// The public System-SC refusal the product applies is exactly the
	// inventory's DENY set of the ESDT dispatch.
	mutations, err := qualSP268PublicTokenMutations(source)
	require.NoError(t, err)
	var denied []string
	for _, row := range rows {
		if row.Layer == "system_sc_dispatch" && row.Class == "DENY" {
			denied = append(denied, row.Key)
		}
	}
	sort.Strings(denied)
	require.Equal(t, denied, mutations, "drwaPublicTokenMutation and the inventory's DENY rows differ")

	counts := make(map[string]map[string]int)
	for _, row := range rows {
		if counts[row.Layer] == nil {
			counts[row.Layer] = make(map[string]int)
		}
		counts[row.Layer][row.Class]++
	}
	layers := make([]string, 0, len(counts))
	for layer := range counts {
		layers = append(layers, layer)
	}
	sort.Strings(layers)
	for _, layer := range layers {
		t.Logf("SP2-68 inventory %s: %v", layer, counts[layer])
	}
	t.Logf("SP2-68 inventory: %d classified rows, %d generated, %d curated routes", len(rows), generatedTotal, len(qualSP268CuratedRoutes))
	require.Equal(t, len(rows), generatedTotal+len(qualSP268CuratedRoutes))
	t.Logf("SP2-68 inventory: %d aggregate generated occurrences (%d distinct)", generatedOccurrences, generatedTotal)
	referenceKinds := qualSP268ReferenceCensus(rows)
	require.Zero(t, referenceKinds[qualSP268InvalidReference], "invalid inventory evidence reference")
	require.Equal(t, len(rows), referenceKinds[qualSP268DocumentaryReference]+referenceKinds[qualSP268CandidateReference])
	t.Logf("SP2-68 evidence references: %d documentary-only, %d unreviewed behavioral candidates; no behavioral credit from this census",
		referenceKinds[qualSP268DocumentaryReference], referenceKinds[qualSP268CandidateReference])
	if out := os.Getenv("SP268_P17_INVENTORY_OUT"); out != "" {
		sort.Slice(rows, func(i, j int) bool {
			return rows[i].Layer+"|"+rows[i].Key < rows[j].Layer+"|"+rows[j].Key
		})
		raw, err := json.MarshalIndent(struct {
			Counts map[string]map[string]int `json:"counts"`
			Rows   []qualSP268Row            `json:"rows"`
		}{counts, rows}, "", " ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(out, append(raw, '\n'), 0o644))
	}
}

// The sentinel's own fault: in each layer one entry point is deliberately
// added to production source (an overlay, never written to disk); the
// generator must find it and the comparison must refuse it as unclassified.
func TestQualSP268ReachabilitySentinelFaults(t *testing.T) {
	base := newQualSP268Source()
	rows := qualSP268AllCurated(t)
	read := func(root, rel string) string {
		raw, err := base.read(root, rel)
		require.NoError(t, err)
		return string(raw)
	}
	replaceOnce := func(text, old, new string) string {
		require.Equal(t, 1, strings.Count(text, old), old)
		return strings.Replace(text, old, new, 1)
	}
	faults := map[string]struct {
		source *qualSP268Source
		key    string
	}{
		"system_sc_dispatch": {base.with("node", "vm/systemSmartContracts/esdt.go", []byte(replaceOnce(read("node", "vm/systemSmartContracts/esdt.go"),
			"switch args.Function {", "switch args.Function {\n\tcase \"p17Unclassified\":\n\t\treturn e.mint(args)"))), `"p17Unclassified"`},
		"builtin_factory": {base.with("vmcommon", qualSP268BuiltinCreatorFile(), []byte(replaceOnce(read("vmcommon", qualSP268BuiltinCreatorFile()),
			"func (b *builtInFuncCreator) CreateBuiltInFunctionContainer() error {",
			"func (b *builtInFuncCreator) CreateBuiltInFunctionContainer() error {\n\t_ = b.builtInFunctions.Add(P17Unclassified, nil)"))), "P17Unclassified"},
		"system_contracts": {base.with("node", "vm/factory/systemSCFactory.go", []byte(read("node", "vm/factory/systemSCFactory.go")+
			"\nfunc (scf *systemSCFactory) p17() { _ = scf.systemSCsContainer.Add(vm.P17UnclassifiedSCAddress, nil) }\n")), "vm.P17UnclassifiedSCAddress"},
		"system_sc_effects": {base.with("node", "vm/systemSmartContracts/p17Unclassified.go", []byte(
			"package systemSmartContracts\nfunc (e *esdt) p17Unclassified() { e.eei.Transfer(nil, nil, nil, []byte(\"ESDTWipe\"), 0) }\n")),
			"vm/systemSmartContracts/p17Unclassified.go:*esdt.p17Unclassified:Transfer[data=[]byte(\"ESDTWipe\")]"},
		"vm_entry_sites": {base.with("node", "process/p17unclassified/entry.go", []byte(
			"package p17unclassified\nfunc run(v interface{ RunSmartContractCall(any) }) { v.RunSmartContractCall(nil) }\n")),
			"process/p17unclassified/entry.go:run:RunSmartContractCall"},
		"wasm_vm_builtin_sites": {base.with("vmgo", "vmhost/p17unclassified/call.go", []byte(
			"package p17unclassified\nfunc call(h interface{ ProcessBuiltInFunction(any) }) { h.ProcessBuiltInFunction(nil) }\n")),
			"vmhost/p17unclassified/call.go:call:ProcessBuiltInFunction"},
		"tx_type_routes": {base.with("node", "process/transaction/shardProcess.go", []byte(replaceOnce(read("node", "process/transaction/shardProcess.go"),
			"\tcase process.RelayedTxV2:\n", "\tcase process.P17Unclassified:\n\t\treturn 0, nil\n\tcase process.RelayedTxV2:\n"))),
			"process/transaction/shardProcess.go:*txProcessor.processTransaction:process.P17Unclassified"},
		"api_routes": {base.with("node", "api/groups/p17Group.go", []byte(
			"package groups\nvar p17 = struct{ Path, Method string }{Path: p17UnclassifiedPath, Method: http.MethodPost}\n")),
			"api/groups/p17Group.go:p17UnclassifiedPath:http.MethodPost"},
		"drwa_named_builtins": {base.with("node", "process/drwa/nativeClassification.go", []byte(replaceOnce(read("node", "process/drwa/nativeClassification.go"),
			"\tif input.Function == AdminEffectFunctionName {", "\tif input.Function == P17UnclassifiedFunctionName {\n\t\treturn nil, nil\n\t}\n\tif input.Function == AdminEffectFunctionName {"))),
			"P17UnclassifiedFunctionName"},
		"drwa_meta_endpoints": {base.with("node", "factory/processing/p17Drivers.go", []byte(
			"package processing\nfunc p17(c interface{ SetDriverOperation(string, any) error }) { _ = c.SetDriverOperation(\"DRWAP17Unclassified\", nil) }\n")),
			"driver:\"DRWAP17Unclassified\""},
	}
	require.Len(t, faults, len(qualSP268Generators), "one fault per generated layer")
	for _, generator := range qualSP268Generators {
		fault, exists := faults[generator.layer]
		require.True(t, exists, generator.layer)
		t.Run(generator.layer, func(t *testing.T) {
			generated, err := generator.generate(fault.source)
			require.NoError(t, err)
			require.Contains(t, generated, fault.key, "the generator finds the added entry")
			err = qualSP268Compare(generator.layer, generated, rows)
			require.ErrorContains(t, err, "unclassified entry")
			require.ErrorContains(t, err, fault.key)
			// The unmodified source is still clean: the fault is the cause.
			clean, err := generator.generate(base)
			require.NoError(t, err)
			require.NoError(t, qualSP268Compare(generator.layer, clean, rows))
		})
	}
	t.Run("stale_classification", func(t *testing.T) {
		generated, err := qualSP268SystemContracts(base)
		require.NoError(t, err)
		require.ErrorContains(t, qualSP268Compare("system_contracts", generated[1:], rows), "classified entry no longer generated")
	})
}

var qualSP268Curated = []qualSP268Row{
	{"system_contracts", "vm.DelegationManagerSCAddress", "NO_TOKEN_DISPATCH", "no ESDT dispatch; its token/account reach is only its system_sc_effects call sites", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_contracts", "vm.ESDTSCAddress", "CLASSIFIED_DISPATCH", "(*esdt).Execute runs executeDRWAESDTCall first: a drwaPublicTokenMutation naming a regulated token returns UserError \"DRWA public operation denied\" before e.execute; DRWA endpoints are layer drwa_meta_endpoints", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"system_contracts", "vm.FirstDelegationSCAddress", "NO_TOKEN_DISPATCH", "no ESDT dispatch; its token/account reach is only its system_sc_effects call sites", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_contracts", "vm.GovernanceSCAddress", "NO_TOKEN_DISPATCH", "no ESDT dispatch; its token/account reach is only its system_sc_effects call sites", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_contracts", "vm.StakingSCAddress", "NO_TOKEN_DISPATCH", "no ESDT dispatch; its token/account reach is only its system_sc_effects call sites", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_contracts", "vm.ValidatorSCAddress", "NO_TOKEN_DISPATCH", "no ESDT dispatch; its token/account reach is only its system_sc_effects call sites", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.changeOwner:SetStorageForAddress", "NO_TOKEN_EFFECT", "writes the delegation manager's own management keys (owner map / management data); no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.claimRewards:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.executeOnValidatorSC:ExecuteOnDestContext[destination=d.validatorSCAddr]", "CLASSIFIED_DISPATCH", "vmContext.ExecuteOnDestContext -> executeDRWASystemCall: an ESDT recipient is classified (drwaPublicTokenMutation), any other recipient runs under executeWithDRWAErrorCheck; destination is a staking/validator/delegation contract", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.saveOwnerToAccount:SetOwnerOperatingOnAccount", "NO_TOKEN_EFFECT", "delegation contract code/owner metadata of a system account; no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.synchronizeOwner:SetOwnerOperatingOnAccount", "NO_TOKEN_EFFECT", "delegation contract code/owner metadata of a system account; no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.unJailNodes:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegation.go:*delegation.withdraw:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegationManager.go:*delegationManager.correctOwnerOnAccount:UpdateCodeDeployerAddress", "NO_TOKEN_EFFECT", "delegation contract code/owner metadata of a system account; no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegationManager.go:*delegationManager.deployNewContract:DeploySystemSC", "NO_TOKEN_EFFECT", "delegation contract code/owner metadata of a system account; no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/delegationManager.go:*delegationManager.executeFuncOnListAddresses:ExecuteOnDestContext[destination=address]", "CLASSIFIED_DISPATCH", "vmContext.ExecuteOnDestContext -> executeDRWASystemCall: an ESDT recipient is classified (drwaPublicTokenMutation), any other recipient runs under executeWithDRWAErrorCheck; destination is a staking/validator/delegation contract", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"system_sc_effects", "vm/systemSmartContracts/delegationManager.go:*delegationManager.mergeValidatorToDelegation:ExecuteOnDestContext[destination=scAddress]", "CLASSIFIED_DISPATCH", "vmContext.ExecuteOnDestContext -> executeDRWASystemCall: an ESDT recipient is classified (drwaPublicTokenMutation), any other recipient runs under executeWithDRWAErrorCheck; destination is a staking/validator/delegation contract", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"system_sc_effects", "vm/systemSmartContracts/delegationManager.go:saveDelegationManagementData:SetStorageForAddress", "NO_TOKEN_EFFECT", "writes the delegation manager's own management keys (owner map / management data); no ESDT or DRWA key", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.addBurnRoleAndSendToAllShards:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.burn:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.claim:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.deleteTransferRoleAddressFromSystemAccount:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.issue:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.mint:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.prepareAndSendRoleChangeData:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.saveTokenAndSendForAll:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.sendAllTransferRoleAddresses:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.sendNewTransferRoleAddressToSystemAccount:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.sendRoleChangeData:Transfer[data=[]byte(esdtSetRoleData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.sendTokenTypeToSystemAccounts:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.toggleFreezeSingleNFT:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.toggleFreeze:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.togglePause:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.transferNFTCreateRole:Transfer[data=[]byte(esdtTransferNFTCreateData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.unSetSpecialRole:SendGlobalSettingToAll", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/esdt.go:*esdt.wipeTokenFromAddress:Transfer[data=[]byte(esdtTransferData)]", "DESTINATION_ADMISSION", "ESDT system contract output to execution shards: the destination runs the named built-in through BlockChainHookImpl.ProcessBuiltInFunction, whose admission refuses a regulated identifier; the originating public function is classified in system_sc_dispatch", "factory/processing:TestQualSP268InstalledShardEveryPublicTokenBuiltinDenied"},
	{"system_sc_effects", "vm/systemSmartContracts/governance.go:*governanceContract.claimAccumulatedFees:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/governance.go:*governanceContract.closeProposal:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/stakingWaitingList.go:*stakingSC.executeOnStakeAtEndOfEpoch:ExecuteOnDestContext[destination=destinationAddress]", "CLASSIFIED_DISPATCH", "vmContext.ExecuteOnDestContext -> executeDRWASystemCall: an ESDT recipient is classified (drwaPublicTokenMutation), any other recipient runs under executeWithDRWAErrorCheck; destination is a staking/validator/delegation contract", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.claim:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.executeOnStakingSC:ExecuteOnDestContext[destination=v.stakingSCAddress]", "CLASSIFIED_DISPATCH", "vmContext.ExecuteOnDestContext -> executeDRWASystemCall: an ESDT recipient is classified (drwaPublicTokenMutation), any other recipient runs under executeWithDRWAErrorCheck; destination is a staking/validator/delegation contract", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.unBondTokens:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.unBond:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.unBondV1:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"system_sc_effects", "vm/systemSmartContracts/validator.go:*validatorSC.unJail:Transfer[data=nil]", "NO_TOKEN_EFFECT", "EGLD value transfer without call data: no built-in or call on the destination", "factory/core:TestQualSP268ReachabilityInventory"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.callSetOwnersOnAddresses:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.changeESDTOwner:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.cleanAdditionalQueue:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.executeRewardTx:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.extractConfigFromESDTContract:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.initDelegationSystemSC:RunSmartContractCreate", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.resetLastUnJailed:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.setMaxNumberOfNodes:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.setMinNumberOfNodes:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.stakeNodesFromQueue:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.swapJailedWithWaiting:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.ToggleUnStakeUnBond:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.unStakeOneNode:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/legacySystemSCs.go:*legacySystemSCProcessor.updateDelegationContracts:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/stakingDataProvider.go:*stakingDataProvider.GetBlsKeyOwner:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/stakingDataProvider.go:*stakingDataProvider.getOwnerInfoFromSC:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/systemSCs.go:*systemSCProcessor.unStakeAllNodesFromQueue:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "epochStart/metachain/systemSCs.go:*systemSCProcessor.updateToGovernanceV2:RunSmartContractCall", "CLASSIFIED_DISPATCH", "metachain epoch-start call into the system VM: staking/validator/delegation/governance functions, or ESDT configChange/getContractConfig (inventory_01 OUT_OF_SCOPE/READ_ONLY); the ESDT recipient is classified by executeDRWASystemCall", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"vm_entry_sites", "process/smartContract/hooks/blockChainHook.go:*BlockChainHookImpl.ExecuteSmartContractCallOnOtherVM:RunSmartContractCall", "CLASSIFIED_DISPATCH", "cross-VM call into the system VM: ESDT recipient classified by executeDRWASystemCall", "process/drwa:TestQualDRWASystemSCDispatchDenials"},
	{"vm_entry_sites", "process/smartContract/process.go:*scProcessor.doDeploySmartContract:RunSmartContractCreate", "CLASSIFIED_DISPATCH", "contract execution: built-ins called by a contract reach BlockChainHookImpl.ProcessBuiltInFunction (admission before effect); system VM calls are classified by executeDRWASystemCall", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"vm_entry_sites", "process/smartContract/process.go:*scProcessor.executeSmartContractCall:RunSmartContractCall", "CLASSIFIED_DISPATCH", "contract execution: built-ins called by a contract reach BlockChainHookImpl.ProcessBuiltInFunction (admission before effect); system VM calls are classified by executeDRWASystemCall", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"vm_entry_sites", "process/smartContract/processorV2/processV2.go:*scProcessor.doDeploySmartContract:RunSmartContractCreate", "CLASSIFIED_DISPATCH", "contract execution: built-ins called by a contract reach BlockChainHookImpl.ProcessBuiltInFunction (admission before effect); system VM calls are classified by executeDRWASystemCall", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"vm_entry_sites", "process/smartContract/processorV2/processV2.go:*scProcessor.executeSmartContractCall:RunSmartContractCall", "CLASSIFIED_DISPATCH", "contract execution: built-ins called by a contract reach BlockChainHookImpl.ProcessBuiltInFunction (admission before effect); system VM calls are classified by executeDRWASystemCall", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"vm_entry_sites", "process/smartContract/scQueryService.go:*SCQueryService.executeScCall:RunSmartContractCall", "QUERY", "read-only query: the API factory installs the DRWA query classification and built-in admission on the query hook; output is never committed", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"wasm_vm_builtin_sites", "vmhost/contexts/blockchain.go:*blockchainContext.ProcessBuiltInFunction:ProcessBuiltInFunction", "CLASSIFIED_DISPATCH", "the wasm VM's blockchain hook is the node's BlockChainHookImpl; ProcessBuiltInFunction runs the admission before account resolution and effects", "factory/core:TestQualSP225HookAdmissionPrecedesNativeEffects"},
	{"wasm_vm_builtin_sites", "vmhost/hostCore/execution.go:*vmHost.callBuiltinFunction:ProcessBuiltInFunction", "CLASSIFIED_DISPATCH", "the wasm VM's blockchain hook is the node's BlockChainHookImpl; ProcessBuiltInFunction runs the admission before account resolution and effects", "factory/core:TestQualSP225HookAdmissionPrecedesNativeEffects"},
	{"wasm_vm_builtin_sites", "vmhost/hostCore/execution.go:*vmHost.ExecuteESDTTransfer:ProcessBuiltInFunction", "CLASSIFIED_DISPATCH", "the wasm VM's blockchain hook is the node's BlockChainHookImpl; ProcessBuiltInFunction runs the admission before account resolution and effects", "factory/core:TestQualSP225HookAdmissionPrecedesNativeEffects"},
	{"tx_type_routes", "process/smartContract/process.go:*scProcessor.ProcessSmartContractResult:process.BuiltInFunctionCall", "CLASSIFIED_DISPATCH", "built-in call: scProcessor.ExecuteBuiltInFunction -> BlockChainHookImpl.ProcessBuiltInFunction (shard) or the system VM classifier (metachain)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/smartContract/process.go:*scProcessor.ProcessSmartContractResult:process.MoveBalance", "NO_TOKEN_EFFECT", "EGLD move or native failure of an unknown type; no built-in, no contract", "factory/core:TestQualSP268ReachabilityInventory"},
	{"tx_type_routes", "process/smartContract/process.go:*scProcessor.ProcessSmartContractResult:process.SCDeployment", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/smartContract/process.go:*scProcessor.ProcessSmartContractResult:process.SCInvoking", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/smartContract/processorV2/processV2.go:*scProcessor.ProcessSmartContractResult:process.BuiltInFunctionCall", "CLASSIFIED_DISPATCH", "built-in call: scProcessor.ExecuteBuiltInFunction -> BlockChainHookImpl.ProcessBuiltInFunction (shard) or the system VM classifier (metachain)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/smartContract/processorV2/processV2.go:*scProcessor.ProcessSmartContractResult:process.MoveBalance", "NO_TOKEN_EFFECT", "EGLD move or native failure of an unknown type; no built-in, no contract", "factory/core:TestQualSP268ReachabilityInventory"},
	{"tx_type_routes", "process/smartContract/processorV2/processV2.go:*scProcessor.ProcessSmartContractResult:process.SCDeployment", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/smartContract/processorV2/processV2.go:*scProcessor.ProcessSmartContractResult:process.SCInvoking", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/transaction/metaProcess.go:*metaTxProcessor.processTransaction:process.BuiltInFunctionCall", "CLASSIFIED_DISPATCH", "built-in call: scProcessor.ExecuteBuiltInFunction -> BlockChainHookImpl.ProcessBuiltInFunction (shard) or the system VM classifier (metachain)", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"tx_type_routes", "process/transaction/metaProcess.go:*metaTxProcessor.processTransaction:process.SCDeployment", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"tx_type_routes", "process/transaction/metaProcess.go:*metaTxProcessor.processTransaction:process.SCInvoking", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "factory/processing:TestQualSP268InstalledMetaEveryPublicMutationAsTransaction"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.BuiltInFunctionCall", "CLASSIFIED_DISPATCH", "built-in call: scProcessor.ExecuteBuiltInFunction -> BlockChainHookImpl.ProcessBuiltInFunction (shard) or the system VM classifier (metachain)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.MoveBalance", "NO_TOKEN_EFFECT", "EGLD move or native failure of an unknown type; no built-in, no contract", "factory/core:TestQualSP268ReachabilityInventory"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.RelayedTx", "WRAPPER", "relayed v1/v2 wrapper: the inner user transaction re-enters processUserTx and its own type route", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.RelayedTxV2", "WRAPPER", "relayed v1/v2 wrapper: the inner user transaction re-enters processUserTx and its own type route", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.SCDeployment", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processTransaction:process.SCInvoking", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processUserTx:default", "NO_TOKEN_EFFECT", "EGLD move or native failure of an unknown type; no built-in, no contract", "factory/core:TestQualSP268ReachabilityInventory"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processUserTx:process.BuiltInFunctionCall", "CLASSIFIED_DISPATCH", "built-in call: scProcessor.ExecuteBuiltInFunction -> BlockChainHookImpl.ProcessBuiltInFunction (shard) or the system VM classifier (metachain)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processUserTx:process.MoveBalance", "NO_TOKEN_EFFECT", "EGLD move or native failure of an unknown type; no built-in, no contract", "factory/core:TestQualSP268ReachabilityInventory"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processUserTx:process.SCDeployment", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"tx_type_routes", "process/transaction/shardProcess.go:*txProcessor.processUserTx:process.SCInvoking", "CLASSIFIED_DISPATCH", "contract deployment or call: vm_entry_sites", "integrationTests/vm:TestQualSP218SAsyncAndContractRoutesDoNotMoveTheRegulatedToken"},
	{"api_routes", "api/groups/addressGroup.go:getAccountPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getAccountsPath:http.MethodPost", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getBalancePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getCodeHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getDataTrieMigrationStatusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getESDTBalancePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getESDTNFTDataPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getESDTsRolesPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getESDTTokensPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getESDTTokensWithRolePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getGuardianData:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getKeyPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getKeysPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getRegisteredNFTsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:getUsernamePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/addressGroup.go:iterateKeysPath:http.MethodPost", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/blockGroup.go:getAlteredAccountsByHash:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/blockGroup.go:getAlteredAccountsByNonce:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/blockGroup.go:getBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/blockGroup.go:getBlockByNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/blockGroup.go:getBlockByRoundPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/hardforkGroup.go:triggerPath:http.MethodPost", "NO_TOKEN_EFFECT", "node administration (hardfork trigger / debug); no account state write", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONMetaBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONMetaBlockByNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONMetaBlockByRoundPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONMiniBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONShardBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONShardBlockByNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONShardBlockByRoundPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONStartOfEpochMetaBlockPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getJSONStartOfEpochValidatorsInfoPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawMetaBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawMetaBlockByNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawMetaBlockByRoundPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawMiniBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawShardBlockByHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawShardBlockByNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawShardBlockByRoundPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/internalGroup.go:getRawStartOfEpochMetaBlockPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:delegatedInfoPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:directStakedInfoPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:economicsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:enableEpochsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:enableEpochsV2Path:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:enableRoundsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:gasConfigPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:genesisBalances:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:genesisNodesConfigPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getConfigPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getESDTsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getESDTSupplyPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getFFTsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getNFTsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getSFTsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:getStatusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/networkGroup.go:ratingsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:bootstrapStatusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:connectedPeersRatingsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:debugPath:http.MethodPost", "NO_TOKEN_EFFECT", "node administration (hardfork trigger / debug); no account state write", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:eligibleManagedKeys:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:epochsLeftInWaiting:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:epochStartDataForEpoch:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:heartbeatStatusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:loadedKeys:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:managedKeysCount:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:managedKeys:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:metricsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:p2pStatusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:peerInfoPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:statusPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/nodeGroup.go:waitingManagedKeys:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/proofGroup.go:getProofCurrentRootHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/proofGroup.go:getProofDataTriePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/proofGroup.go:getProofPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/proofGroup.go:verifyProofPath:http.MethodPost", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:costPath:http.MethodPost", "SIMULATION", "the API resolver's processors run over the API hook with the DRWA query classification and built-in admission; nothing is committed", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/transactionGroup.go:getScrsByTxHashPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:getSelectedTransactionsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:getTransactionPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:getTransactionsPool:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:getVirtualNoncePath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/transactionGroup.go:sendMultiplePath:http.MethodPost", "RAW_SUBMISSION", "submits to the interceptors; execution happens only on the transaction routes (tx_type_routes)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"api_routes", "api/groups/transactionGroup.go:sendTransactionPath:http.MethodPost", "RAW_SUBMISSION", "submits to the interceptors; execution happens only on the transaction routes (tx_type_routes)", "integrationTests/vm:TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched"},
	{"api_routes", "api/groups/transactionGroup.go:simulateSCRCostPath:http.MethodPost", "SIMULATION", "the API resolver's processors run over the API hook with the DRWA query classification and built-in admission; nothing is committed", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/transactionGroup.go:simulateTransactionPath:http.MethodPost", "SIMULATION", "the API resolver's processors run over the API hook with the DRWA query classification and built-in admission; nothing is committed", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/validatorGroup.go:auctionPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/validatorGroup.go:statisticsPath:http.MethodGet", "READ_ONLY", "state or chain read; no execution", "factory/core:TestQualSP268ReachabilityInventory"},
	{"api_routes", "api/groups/vmValuesGroup.go:hexPath:http.MethodPost", "QUERY", "SC query service (vm_entry_sites scQueryService)", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/vmValuesGroup.go:intPath:http.MethodPost", "QUERY", "SC query service (vm_entry_sites scQueryService)", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/vmValuesGroup.go:queryPath:http.MethodPost", "QUERY", "SC query service (vm_entry_sites scQueryService)", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"api_routes", "api/groups/vmValuesGroup.go:stringPath:http.MethodPost", "QUERY", "SC query service (vm_entry_sites scQueryService)", "factory/api:TestQualSP225QueryFactoryInstallsDRWAClassification"},
	{"drwa_named_builtins", "ActivationStateFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_named_builtins", "AdminEffectFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_named_builtins", "BootstrapStateFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_named_builtins", "LifecycleSealFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_named_builtins", "NativeInitialSupplyFunctionName", "PROTECTED_RESERVED", "AdmitBuiltIn refuses generic dispatch of the name before accounts; only the authenticated original owner runs it", "factory/processing:TestQualF4NativeInitialSupplyFactoryReservation"},
	{"drwa_named_builtins", "RegistryDeltaFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_named_builtins", "SetupPhaseFunctionName", "PROTECTED_SELF_AUTH", "carries no public identifier: the function authenticates the metachain ESDT system contract as sender and the shard's own registry membership itself", "factory/processing:TestQualSP238SNoBuiltInCallContentEndsInTheFatalClassOnAShard"},
	{"drwa_meta_endpoints", "callback:callBack", "PROTECTED_CALLBACK", "offered to the registry acknowledger only for CallType AsynchronousCallBack to the ESDT system contract; a direct call naming it is answered by the contract", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAAcknowledgeAdminEffect", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAAcknowledgePhase", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAInstallProgramAuthority", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAOpenRegistrationReadiness", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAOpenSetupPhase", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:EmergencyStageFunctionName", "DRWA_DRIVER", "the selected emergency source installs a direct driver only with its payer and price; without the source the operation is absent", "process/drwa:TestX46EmergencyRouteRequiresSelectedPayerAndPrice"},
	{"drwa_meta_endpoints", "driver:RootAckCreditFunctionName", "DRWA_DRIVER", "the installed root paid acknowledgement owner admits a direct metachain credit only for its authenticated selected transition", "process/drwa:TestC2JRootPaidAckAllShardCredit"},
	{"drwa_meta_endpoints", "driver:DRWARedriveActivationState", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWARedriveAdminEffect", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWARedriveBootstrapState", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWARedriveLifecycleSeal", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWARedriveRegistryDelta", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWARedriveSetupPhase", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAReplicateActivationState", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:DRWAReplicateBootstrapState", "DRWA_DRIVER", "driver operation of an installed owner: refused unless that owner admits it (\"DRWA registration driver operation refused\"); without an owner the contract answers it as an unknown function", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "driver:RootGasAdvanceFunctionName", "DRWA_DRIVER", "the exact selected gas-phase owner admits a funded phase only after the prior canonical receipt; missing or underfunded phases refuse in the synthetic localnet test", "process/drwa:TestC8SourceGasPhaseSpendingAndPinnedRestart"},
	{"drwa_meta_endpoints", "driver:RootGasRetryFunctionName", "DRWA_DRIVER", "the exact selected gas-phase owner binds retry to its original payer and canonical phase proof; a foreign retry refuses in the synthetic localnet test", "process/drwa:TestC8RootCallbackCreditsOnlyPinnedOriginalAndCanonicalProof"},
	{"drwa_meta_endpoints", "driver:RootGasStartFunctionName", "DRWA_DRIVER", "the factory installs the gas-phase owner only for DRWA; the selected start refuses asset value and underfunding in the synthetic localnet test", "process/drwa:TestC8SourceGasPhaseSpendingAndPinnedRestart"},
	{"drwa_meta_endpoints", "driver:routes.Function", "DRWA_DRIVER", "conditional emergency source driver: absent without a selected native source; the test-only fixture always refuses and gives no positive admission or authentic-source credit", "factory/processing:TestR47SyntheticNativeCallerRequiresInstalledSourceAndExactFunding"},
	{"drwa_meta_endpoints", "lease:DRWAActivateProgram", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWAAdmitIssuer", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWACancelBootstrapIntent", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWAEnrolProgrammeAuthorities", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWAOpenProgram", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWARegisterBootstrapIntent", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWARegisterToken", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWASealSetup", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
	{"drwa_meta_endpoints", "lease:DRWAWithdrawAdmission", "PROTECTED_LEASE", "runs only under the lease of its original transaction (native validation receipt and metachain admission); a raw call without the lease is refused", "factory/processing:TestQualSP268InstalledMetaDRWAEndpointsRefuseRawCalls"},
}
