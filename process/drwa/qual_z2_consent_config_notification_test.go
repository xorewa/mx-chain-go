package drwa

import (
	"reflect"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// A configuration notification is an inert interface operation. The
// zero-valued fixture is not admitted, validated, or executed.
func TestQualZ2ConsentConfigNotificationDoesNotMutateFixture(t *testing.T) {
	candidate := &PrivilegedConsentCandidate{}
	expected := &PrivilegedConsentCandidate{}
	candidate.SetNewGasConfig(&vmcommon.GasCost{})
	if !reflect.DeepEqual(expected, candidate) {
		t.Fatal("configuration notification unexpectedly modified the detached fixture")
	}
}
