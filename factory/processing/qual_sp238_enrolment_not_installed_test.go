package processing

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// NOT INSTALLED, pinned on a factory-built metachain: the enrolment
// operation of SP2-38 exists as a function of the registration ingress and is
// registered by no factory; its name is in no lease-bound set. A transaction
// that calls it reaches the native ESDT contract's own dispatch and is
// refused there as a function the contract does not have - an ordinary
// failed transaction, nothing of the node's DRWA records changed. The commit
// that installs the operation moves this test.
func TestQualSP238TheEnrolmentOperationIsNotInstalledOnAFactoryBuiltMetachain(t *testing.T) {
	require.False(t, vm.IsDRWALeaseOperation(drwa.ProgrammeEnrolmentFunctionName))
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	count := r.value("DRWA@registry@count")
	budget := r.value("DRWA@scopedAdmission@budget")
	require.NotEmpty(t, budget)

	last, err, seen := r.send(0, drwa.ProgrammeEnrolmentFunctionName+"@01@02@03@04")
	require.NoError(t, err, "an ordinary failed transaction, not a processing error")
	require.Equal(t, 0, last)
	t.Logf("SP2-38_ENROLMENT_NOT_INSTALLED outcome: %q", seen)
	require.Len(t, seen, 1)
	require.True(t, strings.HasPrefix(seen[0], "signalError|"), "%q", seen[0])
	require.True(t, strings.HasSuffix(seen[0], "|invalid method to call"), "the native contract's own refusal of an unknown function: %q", seen[0])
	require.Equal(t, count, r.value("DRWA@registry@count"))
	require.Equal(t, budget, r.value("DRWA@scopedAdmission@budget"))
	require.Equal(t, drwaBuilders.U64(0), count)
}
