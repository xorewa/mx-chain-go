package vm

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-38: the closed set of lease-bound functions of the ESDT system
// contract, pinned by name. A name added to the set fails this test until it
// is listed here (and then fails the sweep register of process/drwa until it
// has its standing sweep).
func TestQualSP238LeaseBoundFunctionsAreTheClosedSet(t *testing.T) {
	names := DRWALeaseOperationFunctions()
	// DRWAEnrolProgrammeAuthorities listed with the enrolment's installation,
	// DRWAAdmitIssuer with the admission operation's.
	require.Equal(t, []string{"DRWAActivateProgram", "DRWAAdmitIssuer", "DRWACancelBootstrapIntent", "DRWAEnrolProgrammeAuthorities",
		"DRWAOpenProgram", "DRWARegisterBootstrapIntent", "DRWARegisterToken", "DRWASealSetup", "DRWAWithdrawAdmission"}, names)
	require.True(t, sort.StringsAreSorted(names))
	for _, name := range names {
		require.True(t, IsDRWALeaseOperation(name), name)
	}
	for _, name := range []string{"", "issue", "transferOwnership", "drwaregistertoken", "DRWARegisterToken ", "DRWARegistryDelta",
		"DRWAOpenRegistrationReadiness"} {
		require.False(t, IsDRWALeaseOperation(name), name)
	}
	// The returned list is a copy.
	names[0] = "changed"
	require.Equal(t, "DRWAActivateProgram", DRWALeaseOperationFunctions()[0])
}
