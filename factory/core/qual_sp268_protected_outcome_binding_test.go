package core

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SP2-68 finding I2 (117f88d06e): TestQualSP268I2BehaviouralEvidenceIndex
// checks that each behavioural row names an existing test; it does not
// execute a protected route. Every PROTECTED_* reachability row is bound here
// to a test of factory/processing that executes that route on the installed
// node and asserts its outcome (qual_sp268_protected_route_outcomes_test.go,
// qual_sp268_protected_original_routes_test.go).
// A row without such a test is listed as a stated gap; a new protected row
// fails this test until it is bound or stated.

const qualSP268ProtectedOutcomeFile = "factory/processing/qual_sp268_protected_route_outcomes_test.go"

var qualSP268ProtectedOutcomeByClass = map[string]string{
	"PROTECTED_ADMIN":     "factory/processing:TestQualSP268ProtectedAdminBuiltinsRefusedOnInstalledShard",
	"PROTECTED_SELF_AUTH": "factory/processing:TestQualSP268ProtectedSelfAuthBuiltinsRefuseForeignCaller",
	"PROTECTED_RESERVED":  "factory/processing:TestQualSP268ProtectedReservedInitialSupplyRefused",
	"PROTECTED_LEASE":     "factory/processing:TestQualSP268ProtectedMetaLeaseAndCallbackRefused",
	"PROTECTED_CALLBACK":  "factory/processing:TestQualSP268ProtectedMetaLeaseAndCallbackRefused",
}

// The two PROTECTED_ORIGINAL rows are selected only by the native
// direct-holder owner that the block-processor creator installs. Under owner
// entry 331, option E', an original is selected only for a record naming a
// registered token, which no frame decodes on the JSON-marshaller node that
// the factory's own newBlockProcessor constructs in tests; their tests run on
// the protobuf shard built from the creator's functions, with the production
// owner, registry and processors (qual_claude_six_eprime_protected_originals_test.go).
// The creator's own wiring of that owner and both classifications is pinned
// by TestQualClaudeSixEPrimeCreatorInstallsBothClassifications.
var qualSP268ProtectedOutcomeByRow = map[string]string{
	"curated_routes|process/smartContract/hooks/blockChainHook.go:*BlockChainHookImpl.SaveNFTMetaDataToSystemAccount": "factory/processing:TestQualSP268ProtectedMetaDataSaveOnInstalledShard",
	"curated_routes|vm/systemSmartContracts/drwaPublicCall.go:*vmContext.WithDRWAAccountDeletion":                     "factory/processing:TestQualSP268ProtectedAccountDeletionOnInstalledSystemVM",
	"curated_routes|process/transaction/drwaOriginalValidation.go:*txProcessor.processDRWAOriginal":                   "factory/processing:TestQualClaudeSixEPrimeProtectedOriginalRoute",
	"curated_routes|process/transaction/drwaOriginalValidation.go:*txProcessor.processDRWAHolderDecisionOriginal":     "factory/processing:TestQualClaudeSixEPrimeProtectedHolderDecisionOriginal",
}

// Stated gaps: protected routes this binding does not execute (none).
var qualSP268ProtectedOutcomeGaps = map[string]string{}

func qualSP268ProtectedAdminLiteral(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", qualSP268ProtectedOutcomeFile))
	require.NoError(t, err)
	const open = "var qualSP268ProtectedAdminBuiltins = []string{\n"
	text := string(raw)
	start := strings.Index(text, open)
	require.GreaterOrEqual(t, start, 0, "the PROTECTED_ADMIN list of the outcome test")
	body := text[start+len(open):]
	body = body[:strings.Index(body, "\n}")]
	var names []string
	for _, line := range strings.Split(body, "\n") {
		if name := strings.TrimSuffix(strings.TrimSpace(line), ","); name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func TestQualSP268I2ProtectedRowsHaveOutcomeTests(t *testing.T) {
	index := qualSP268I2EvidenceIndex()
	keys := map[string][]string{}
	census := map[string]int{}
	bound, gaps := 0, 0
	for _, row := range qualSP268AllCuratedBase(t) {
		if !strings.HasPrefix(row.Class, "PROTECTED_") {
			continue
		}
		id := row.Layer + "|" + row.Key
		census[row.Class]++
		keys[row.Class] = append(keys[row.Class], row.Key)
		_, indexed := index[id]
		require.True(t, indexed, "%s: a protected row is in the behavioural index", id)
		test, byRow := qualSP268ProtectedOutcomeByRow[id]
		if !byRow {
			test = qualSP268ProtectedOutcomeByClass[row.Class]
		}
		if reason, gap := qualSP268ProtectedOutcomeGaps[id]; gap {
			require.Empty(t, test, id)
			require.NotEmpty(t, reason, id)
			gaps++
			continue
		}
		require.NotEmpty(t, test, "%s: no outcome test and no stated gap", id)
		require.True(t, qualSP268TestExists(t, test), "%s: %s does not exist", id, test)
		bound++
	}
	require.Equal(t, map[string]int{"PROTECTED_ADMIN": 17, "PROTECTED_SELF_AUTH": 6, "PROTECTED_RESERVED": 1,
		"PROTECTED_LEASE": 9, "PROTECTED_CALLBACK": 1, "PROTECTED_GUARD": 2, "PROTECTED_ORIGINAL": 2}, census)
	require.Len(t, qualSP268ProtectedOutcomeGaps, gaps, "every stated gap is a protected row")

	// The class roster includes rows with an exact per-row outcome test.
	for class := range keys {
		sort.Strings(keys[class])
	}
	require.Equal(t, qualSP268ProtectedAdminLiteral(t), keys["PROTECTED_ADMIN"], "the outcome test runs every PROTECTED_ADMIN built-in")
	var leases []string
	for _, name := range vm.DRWALeaseOperationFunctions() {
		leases = append(leases, "lease:"+name)
	}
	sort.Strings(leases)
	require.Equal(t, leases, keys["PROTECTED_LEASE"], "the outcome test runs vm.DRWALeaseOperationFunctions()")
	require.Equal(t, []string{"callback:callBack"}, keys["PROTECTED_CALLBACK"])
	require.Equal(t, []string{"ActivationStateFunctionName", "AdminEffectFunctionName", "BootstrapStateFunctionName",
		"LifecycleSealFunctionName", "RegistryDeltaFunctionName", "SetupPhaseFunctionName"}, keys["PROTECTED_SELF_AUTH"])
	require.Equal(t, []string{"NativeInitialSupplyFunctionName"}, keys["PROTECTED_RESERVED"])
	t.Logf("SP2-68 I2 protected rows: %v; %d bound to an outcome test, %d stated gaps", census, bound, gaps)
}
