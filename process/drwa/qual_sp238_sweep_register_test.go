package drwa

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// Owner decision 77 (A): "a standing sweep test per lease-bound operation that
// fails if the fatal error appears; no node enables the registration ingress
// before that test exists for every operation." This is the register: every
// lease-bound function of vm's set and every driver operation a node can
// register, each either with the sweep test that covers it — which must exist
// in this package — or named as OWED. An operation added without a line here
// fails this test; so does a new registration site of a driver operation in
// the factory. While any line is owed, the ingress switch must stay unset by
// product code (factory/processing TestQualSP238TheSwitchIsSetByNoProductCode).
func TestQualSP238EveryOperationHasItsStandingSweepOrIsOwed(t *testing.T) {
	swept := map[string]string{
		vm.DRWARegistrationFunction:        "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWABootstrapIntentFunction:     "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWAAdmissionWithdrawalFunction: "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWAIntentCancellationFunction:  "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWAProgrammeEnrolmentFunction:  "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWAAdmissionDecisionFunction:   "TestQualSP238NoTransactionContentEndsInTheFatalClass",
		vm.DRWAActivationFunction:          "TestQualSP238NoActivationContentEndsInTheFatalClass",
	}
	for _, name := range PhaseDriverFunctionNames() {
		swept[name] = "TestQualSP238NoDriverContentEndsInTheFatalClass"
	}
	// OWED: no standing sweep exists. Each line is a defect of the row until
	// its sweep exists and the line moves above.
	owed := map[string]string{}
	for _, name := range RegistrationDriverFunctionNames() {
		swept[name] = "TestQualSP238NoRegistrationDriverContentEndsInTheFatalClass"
	}
	// The setup half's driver operations (factory/processing/drwaSetup.go).
	setupDrivers := []string{SetupPhaseOpenFunctionName, SetupPhaseRedriveFunctionName, LifecycleSealRedriveFunctionName}
	for _, name := range append([]string{vm.DRWASetupSealFunction, vm.DRWASetupOpenFunction}, setupDrivers...) {
		swept[name] = "TestQualSP238SNoTransactionContentEndsInTheFatalClass"
	}

	// Every operation there is.
	all := append(vm.DRWALeaseOperationFunctions(), RegistrationDriverFunctionNames()...)
	all = append(all, PhaseDriverFunctionNames()...)
	all = append(all, setupDrivers...)
	seen := map[string]struct{}{}
	for _, name := range all {
		_, twice := seen[name]
		require.False(t, twice, "%s is named by two sets", name)
		seen[name] = struct{}{}
		_, isSwept := swept[name]
		_, isOwed := owed[name]
		require.True(t, isSwept != isOwed, "%s must be either swept or owed", name)
	}
	require.Len(t, seen, len(swept)+len(owed), "the register names an operation that does not exist")

	// Every sweep named exists in this package.
	sources := ""
	files, err := filepath.Glob("*_test.go")
	require.NoError(t, err)
	for _, file := range files {
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		sources += string(raw)
	}
	for name, test := range swept {
		require.Contains(t, sources, "func "+test+"(t *testing.T)", "%s names a sweep that does not exist", name)
	}

	// The factory's registration sites of driver operations: exactly the two
	// known. A new site registers names this register does not know.
	// Both individual dispatch registration and the atomic phase batch
	// are sites that must be represented by the standing sweep register.
	site := regexp.MustCompile(`\.(?:SetDriverOperation|SetPhaseDriverOperations)\(`)
	product, err := filepath.Glob("../../factory/processing/*.go")
	require.NoError(t, err)
	var sites []string
	for _, file := range product {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		for range site.FindAllIndex(raw, -1) {
			sites = append(sites, filepath.Base(file))
		}
	}
	sort.Strings(sites)
	require.Equal(t, []string{"drwaEmergencySources.go", "drwaPhaseDrivers.go", "drwaSetup.go"}, sites)

	names := make([]string, 0, len(owed))
	for name, reason := range owed {
		names = append(names, name+": "+reason)
	}
	sort.Strings(names)
	t.Logf("OWED standing sweeps (%d):\n%s", len(names), strings.Join(names, "\n"))
	require.Len(t, owed, 0, "the owed list changed: update this number only together with the list")
}
