package drwa

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

const (
	sp220LogicalEmergencyHead  = "DRWA@emergencyHead@experimental1@"
	sp220LogicalHolderDecision = "DRWA@holderDecision@experimental1@"
)

var sp220ExpectedLiteralDomains = []string{
	"DRWA@CEB@",
	"DRWA@adminApplied@",
	"DRWA@adminHistory@",
	"DRWA@bootstrapStateAck@",
	"DRWA@burnReadiness@",
	"DRWA@carrierFunding@",
	"DRWA@convergence@",
	"DRWA@convergenceAck@",
	"DRWA@convergenceEntitlement@",
	"DRWA@convergenceParent@",
	"DRWA@convergenceReceipt@",
	"DRWA@convergenceReserve@",
	"DRWA@currentCEB@",
	"DRWA@d01SyntheticCurrent@",
	"DRWA@d01SyntheticEnrollment@",
	"DRWA@dependency@",
	sp220LogicalEmergencyHead,
	"DRWA@emergencyHistory@",
	"DRWA@emergencyReplicaHistory@",
	"DRWA@emergencyReserve@",
	"DRWA@governedAction@",
	"DRWA@head@",
	sp220LogicalHolderDecision,
	"DRWA@holderProfile@experimental1@",
	"DRWA@lifecycle@",
	"DRWA@lifecycleSealAck@",
	"DRWA@m8@currentRootAuthority@",
	"DRWA@m8@rootVersion@",
	"DRWA@m8@rootVersionIdentity@",
	"DRWA@membership@",
	"DRWA@membershipIndex@count",
	"DRWA@membershipIndex@entry@",
	"DRWA@metaLinkR1@",
	"DRWA@openEffect@",
	"DRWA@openEffectLeg@",
	"DRWA@openEffects@",
	"DRWA@openEffects@member@",
	"DRWA@paidOriginalIndex@",
	"DRWA@param@actionClasses",
	"DRWA@param@budgetLimits",
	"DRWA@param@maxEverRegulatedTokens",
	"DRWA@param@registryProofBytes",
	"DRWA@param@reservedManager",
	"DRWA@plane@current",
	"DRWA@plane@state",
	"DRWA@positions@",
	"DRWA@privilegedConsent@record@",
	"DRWA@profile@minimum",
	"DRWA@programAuthority@set@",
	"DRWA@programAuthority@token@",
	"DRWA@programme-recovery@",
	// Y08's effect-id state and exact-version wait queue are protected
	// system-account descendants, test-wired behind the closed recipient route.
	"DRWA@recipientEffect@experimental1@",
	"DRWA@recipientReady@experimental1@", // Y08 durable head-promotion FIFO, route closed
	"DRWA@recipientWait@experimental1@",
	"DRWA@registration@activation@",
	"DRWA@registration@intent@",
	"DRWA@registration@token@",
	"DRWA@registrationEffects@",
	"DRWA@registry@count",
	"DRWA@registry@entry@",
	"DRWA@registry@member@",
	"DRWA@registryRecorded@count",
	"DRWA@registryRecorded@ordinal@",
	"DRWA@registryRecorded@retentionAnchorV1",
	"DRWA@requalification@",
	"DRWA@rootGasPhase@",
	"DRWA@rootGasPhaseTotal",
	"DRWA@scopedAdmission@",
	"DRWA@setupAdminMutationFence@",
	"DRWA@setupAdminWindow@",
	"DRWA@setupInitialized@",
	"DRWA@setupPreSealAdmin@",
	"DRWA@setupQuiescenceState@",
	"DRWA@setupReadinessState@",
	"DRWA@setupRoleHistory@",
	"DRWA@setupSealState@",
	"DRWA@sourceGrant@",
	"DRWA@sourceReceipt@",
	"DRWA@supply@",
	"DRWA@supplyEvidence@",
	"DRWA@terminalAttestationMaterial@",
	"DRWA@terminalRetirementEvidence@",
	"DRWA@valueEffect@experimental1@",
}

// sp220ProductionDomains is an executable census of every literal DRWA domain
// owned by runtime source in this repository. A physical domain must be rooted
// in the native protected namespace in the same expression. The two logical
// finality-record classes are deliberately nested below pendingFinalPrefix by
// their owner. Test-only trees and files are excluded from the production
// census.
//
// Keeping this derived from the production syntax makes a newly introduced or
// accidentally de-prefixed descendant fail this row's invariant test instead
// of silently falling outside a hand-maintained list.
func sp220ProductionDomains(t *testing.T) (physical []string, logical []string) {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	require.True(t, ok)
	dir := filepath.Dir(thisFile)
	repositoryRoot := filepath.Clean(filepath.Join(dir, "..", ".."))
	sourceFiles := make([]string, 0, len(sp220ExpectedLiteralDomains))
	err := filepath.WalkDir(repositoryRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "integrationTests", "mock", "mocks", "testdata", "testscommon", "vendor":
				if path != repositoryRoot {
					return fs.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(raw), "DRWA@") {
			sourceFiles = append(sourceFiles, path)
		}
		return nil
	})
	require.NoError(t, err)
	sort.Strings(sourceFiles)

	physicalSet := make(map[string]struct{})
	logicalSet := make(map[string]struct{})
	allowedLogical := map[string]struct{}{
		sp220LogicalEmergencyHead:  {},
		sp220LogicalHolderDecision: {},
	}
	fset := token.NewFileSet()
	for _, path := range sourceFiles {
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, parseErr, path)
		coreAlias := "core"
		for _, imported := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(imported.Path.Value)
			require.NoError(t, unquoteErr)
			if importPath == "github.com/multiversx/mx-chain-core-go/core" && imported.Name != nil {
				coreAlias = imported.Name.Name
			}
		}
		stack := make([]ast.Node, 0, 16)
		ast.Inspect(file, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, node)
			literal, isLiteral := node.(*ast.BasicLit)
			if !isLiteral || literal.Kind != token.STRING {
				return true
			}
			value, unquoteErr := strconv.Unquote(literal.Value)
			require.NoError(t, unquoteErr)
			if !strings.Contains(value, "DRWA@") {
				return true
			}

			var enclosing ast.Expr
			for index := len(stack) - 2; index >= 0; index-- {
				if expression, isExpression := stack[index].(ast.Expr); isExpression {
					enclosing = expression
					break
				}
			}
			rooted := false
			if enclosing != nil {
				ast.Inspect(enclosing, func(candidate ast.Node) bool {
					selector, isSelector := candidate.(*ast.SelectorExpr)
					identifier, isIdentifier := sp220SelectorX(selector)
					if isSelector && isIdentifier && identifier.Name == coreAlias && selector.Sel.Name == "ProtectedKeyPrefix" {
						rooted = true
					}
					return true
				})
			}
			if rooted {
				physicalSet[core.ProtectedKeyPrefix+value] = struct{}{}
				return true
			}
			_, allowed := allowedLogical[value]
			require.Truef(t, allowed, "unprotected DRWA literal %q at %s", value, fset.Position(literal.Pos()))
			logicalSet[value] = struct{}{}
			return true
		})
	}

	for value := range physicalSet {
		physical = append(physical, value)
	}
	for value := range logicalSet {
		logical = append(logical, value)
	}
	sort.Strings(physical)
	sort.Strings(logical)
	return physical, logical
}

func sp220SelectorX(selector *ast.SelectorExpr) (*ast.Ident, bool) {
	if selector == nil {
		return nil, false
	}
	identifier, ok := selector.X.(*ast.Ident)
	return identifier, ok
}

func sp220AllPhysicalDomains(t *testing.T) ([]string, []string) {
	t.Helper()
	physical, logical := sp220ProductionDomains(t)
	return sp220NestLogicalDomains(physical, logical), logical
}

func sp220NestLogicalDomains(physical, logical []string) []string {
	physical = append([]string(nil), physical...)
	for _, value := range logical {
		physical = append(physical, pendingFinalPrefix+"final@"+value)
	}
	sort.Strings(physical)
	return physical
}

func TestQualX70SP220ProductionDescendantsRemainProtected(t *testing.T) {
	productionPhysical, logical := sp220ProductionDomains(t)
	literals := append([]string(nil), logical...)
	for _, domain := range productionPhysical {
		literals = append(literals, strings.TrimPrefix(domain, core.ProtectedKeyPrefix))
	}
	sort.Strings(literals)
	require.Equal(t, sp220ExpectedLiteralDomains, literals, "the production descendant census must be reconciled exactly")
	require.Equal(t, []string{sp220LogicalEmergencyHead, sp220LogicalHolderDecision}, logical)
	for _, domain := range logical {
		require.True(t, vmcommon.IsAllowedToSaveUnderKey([]byte(domain)), domain)
		require.True(t, process.IsAllowedToSaveUnderKey([]byte(domain)), domain)
	}
	physical := sp220NestLogicalDomains(productionPhysical, logical)
	require.Len(t, physical, len(sp220ExpectedLiteralDomains))

	seenOrdinary := make(map[string]struct{}, len(physical))
	for _, domain := range physical {
		require.True(t, strings.HasPrefix(domain, core.ProtectedKeyPrefix+"DRWA@"), domain)
		require.False(t, vmcommon.IsAllowedToSaveUnderKey([]byte(domain)), domain)
		require.False(t, process.IsAllowedToSaveUnderKey([]byte(domain)), domain)

		ordinary := strings.TrimPrefix(domain, core.ProtectedKeyPrefix)
		require.NotEqual(t, domain, ordinary)
		require.True(t, vmcommon.IsAllowedToSaveUnderKey([]byte(ordinary)), ordinary)
		require.True(t, process.IsAllowedToSaveUnderKey([]byte(ordinary)), ordinary)
		seenOrdinary[ordinary] = struct{}{}
	}
	require.Len(t, seenOrdinary, len(sp220ExpectedLiteralDomains))
}

func TestQualX70SP220NativeWriteGateCoversProductionDescendants(t *testing.T) {
	for _, auto := range []bool{false, true} {
		t.Run(strconv.FormatBool(auto), func(t *testing.T) {
			sp220AssertNativeWriteGate(t, auto)
		})
	}
}

func sp220AssertNativeWriteGate(t *testing.T, auto bool) {
	t.Helper()
	physical, logical := sp220AllPhysicalDomains(t)
	with := fuzzSP220ProtectedStore(t, auto)
	without := fuzzSP220PlainStore(t, auto)
	before := with.records(t)
	function, err := builtInFunctions.NewSaveKeyValueStorageFunc(
		vmcommon.BaseOperationCost{StorePerByte: 1, PersistPerByte: 1, DataCopyPerByte: 1},
		1,
		with.fixture.args.EnableEpochsHandler,
	)
	require.NoError(t, err)

	for _, domain := range physical {
		arguments := [][]byte{[]byte(domain), []byte("refused")}
		actual := with.call(t, function, core.SystemAccountAddress, core.SystemAccountAddress, 1_000_000, arguments)
		expected := without.call(t, function, core.SystemAccountAddress, core.SystemAccountAddress, 1_000_000, arguments)
		require.ErrorIs(t, actual.err, builtInFunctions.ErrOperationNotPermitted, domain)
		require.Equal(t, expected.err, actual.err, domain)
		require.True(t, reflect.DeepEqual(expected.output, actual.output), domain)
		require.False(t, actual.saved, domain)
	}
	require.Equal(t, before, with.records(t))

	ordinarySet := make(map[string]struct{}, len(physical))
	for _, domain := range physical {
		ordinarySet[strings.TrimPrefix(domain, core.ProtectedKeyPrefix)] = struct{}{}
	}
	for _, domain := range logical {
		ordinarySet[domain] = struct{}{}
	}
	ordinary := make([]string, 0, len(ordinarySet))
	for key := range ordinarySet {
		ordinary = append(ordinary, key)
	}
	sort.Strings(ordinary)
	arguments := make([][]byte, 0, len(ordinary)*2)
	for _, key := range ordinary {
		arguments = append(arguments, []byte(key), []byte("ordinary-value"))
	}
	actual := with.call(t, function, core.SystemAccountAddress, core.SystemAccountAddress, 10_000_000, arguments)
	expected := without.call(t, function, core.SystemAccountAddress, core.SystemAccountAddress, 10_000_000, arguments)
	require.NoError(t, actual.err)
	require.Equal(t, expected.err, actual.err)
	require.True(t, reflect.DeepEqual(expected.output, actual.output))
	require.True(t, actual.saved)
	for _, key := range ordinary {
		require.Equal(t, without.read(t, core.SystemAccountAddress, []byte(key)), with.read(t, core.SystemAccountAddress, []byte(key)), key)
	}
	require.Equal(t, before, with.records(t))
	_, err = with.fixture.adb.Commit()
	require.NoError(t, err)
	require.Equal(t, before, with.records(t))
}
