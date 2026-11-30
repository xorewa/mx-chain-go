package processing

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// The enrolment operation of SP2-38 is INSTALLED by the factory only on a
// node given its price (the enrolment-gas input, an undecided parameter: no
// value is chosen). Before the installing commit this file pinned the
// operation as NOT INSTALLED anywhere: its name in no lease-bound set, a
// call refused by the native ESDT contract's own dispatch as "invalid method
// to call" (TestQualSP238TheEnrolmentOperationIsNotInstalledOnAFactoryBuiltMetachain).
//
// A factory-built metachain WITHOUT the input: the name is lease-bound, no
// operation is registered for it, and a call is an ordinary failed
// transaction - never a processing error - that changes nothing of the
// node's DRWA records.
func TestQualSP238TheEnrolmentOperationIsNotInstalledOnANodeWithoutItsPrice(t *testing.T) {
	require.True(t, vm.IsDRWALeaseOperation(drwa.ProgrammeEnrolmentFunctionName))
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	require.Zero(t, r.w.node.pcf.drwaRegistrationIngressInputs.enrolGas, "this node has no enrolment price")
	count := r.value("DRWA@registry@count")
	budget := r.value("DRWA@scopedAdmission@budget")
	require.NotEmpty(t, budget)

	last, err, seen := r.send(0, drwa.ProgrammeEnrolmentFunctionName+"@01@02@03@04")
	require.NoError(t, err, "an ordinary failed transaction, not a processing error")
	require.Equal(t, 0, last)
	t.Logf("SP2-38_ENROLMENT_WITHOUT_PRICE outcome: %q", seen)
	// MEASURED: the lease's not-executable answer for a lease-bound name with
	// no operation registered on this node.
	require.Len(t, seen, 1)
	require.True(t, strings.HasPrefix(seen[0], "signalError|"), "%q", seen[0])
	require.Contains(t, seen[0], "transaction is not executable", "%q", seen[0])
	require.Equal(t, count, r.value("DRWA@registry@count"))
	require.Equal(t, budget, r.value("DRWA@scopedAdmission@budget"))
	require.Equal(t, drwaBuilders.U64(0), count)
}

// The factory installs the operation exactly when the node has the input:
// with it the name is registered (a second registration is refused), without
// it the name is free. The same for the admission operation of owner decision
// 114 item 4 and its admitGas input (added with that operation).
func TestQualSP238TheFactoryInstallsTheEnrolmentOnlyWithItsPrice(t *testing.T) {
	stub := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, drwa.ErrRegistrationIngress }
	for name, price := range map[string]func(inputs *drwaRegistrationIngressInputs){
		drwa.ProgrammeEnrolmentFunctionName: func(inputs *drwaRegistrationIngressInputs) { inputs.enrolGas = 3000000 },
		drwa.AdmissionDecisionFunctionName:  func(inputs *drwaRegistrationIngressInputs) { inputs.admitGas = 3000000 },
	} {
		for _, priced := range []bool{false, true} {
			node := qualSP238IngressNode(t, true)
			inputs := &drwaRegistrationIngressInputs{maxValidity: 100}
			if priced {
				price(inputs)
			}
			node.pcf.drwaRegistrationIngressInputs = inputs
			require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
			require.NotNil(t, node.pcf.DRWARegistrationIngress())
			err := node.owner.SetLeaseOperation(name, stub)
			if priced {
				require.Error(t, err, "%s installed: the name is already registered", name)
				continue
			}
			require.NoError(t, err, "%s not installed: the name was free", name)
		}
	}
}
