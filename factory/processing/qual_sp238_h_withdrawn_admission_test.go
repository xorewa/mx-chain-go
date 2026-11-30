package processing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// K.13 inventory case P18 (Part A L2390-2396: "… current unexpired
// unwithdrawn admission"; SP2-31): after the issuer's admission decision is
// withdrawn, the activation of a token registered under it is denied; the
// registration that completed before the withdrawal is not touched.
//
// On the world in which every node is built by the product's factory. The
// withdrawal is the permanent withdrawal record of the exact decision
// (process/drwa/admissionWithdrawal.go: the record under "withdrawn" with the
// decision's own bytes) - PLANTED here, since no ingress for a withdrawal is
// installed on a node; the authorised withdrawal operation has its own tests
// in SP2-31. Three worlds:
//   - the record with the decision's exact bytes: the activation is denied as
//     a failed call of the issuer's transaction, with no processor error and
//     no DRWA execution failure, and writes nothing; the token stays in
//     BootstrapDeny, its association, consumed intent and registry member
//     as they were;
//   - a withdrawal record with OTHER bytes under the same identity: denied
//     too - an inconsistent record is an error of the read, never "admitted";
//   - no withdrawal: the same world activates.
func TestQualSP238ActivationAfterTheAdmissionsWithdrawalIsDeniedOnTheFactoryBuiltWorld(t *testing.T) {
	const decisionName = "the issuer's admission decision"
	for label, record := range map[string]func(decision []byte) []byte{
		"withdrawn": func(decision []byte) []byte { return bytes.Clone(decision) },
		"a withdrawal record of other bytes": func(decision []byte) []byte {
			other := bytes.Clone(decision)
			other[len(other)-1] ^= 1
			return other
		},
	} {
		a := qualSP238HActivationNew(t)
		meta := a.reached.lease.node.user
		decisionKey := a.planted[decisionName]
		decision := a.value(meta, decisionKey)
		require.NotEmpty(t, decision, label)
		require.Equal(t, 1, bytes.Count(decisionKey, []byte("@decision@")), label)
		withdrawnKey := bytes.Replace(decisionKey, []byte("@decision@"), []byte("@withdrawn@"), 1)
		require.Empty(t, a.value(meta, withdrawnKey), "%s: not withdrawn before", label)

		kept := map[string][]byte{}
		for _, name := range []string{"the token's association", "the consumed intent", "the Activation record (BootstrapDeny)", "the registry member"} {
			kept[name] = a.value(meta, a.planted[name])
			require.NotEmpty(t, kept[name], name)
		}
		account, err := meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(withdrawnKey, record(decision)))
		// PLANTED with the withdrawal record (fixture completion, owner
		// decision 115): the issuer's standing record of the scope as the
		// issuer's first withdrawal there leaves it - 0x0000000000000001
		// (Lane E's form for the correction of DEFECTS 41 and 46). No
		// product code of this tree reads it; a withdrawal's count in the
		// second budget record is not planted (its form is with the owner).
		require.Equal(t, make([]byte, 8), a.value(meta, a.standingKey), "%s: in force before", label)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(a.standingKey, []byte{0, 0, 0, 0, 0, 0, 0, 1}))
		require.NoError(t, meta.SaveAccount(account))
		before, err := meta.Commit()
		require.NoError(t, err)

		last, err, outcome := a.send()
		require.NoError(t, err, label)
		require.Equal(t, 0, last, "%s: the transaction is processed", label)
		require.NoError(t, a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError(), label)
		require.Len(t, outcome, 1, "%s: %q", label, outcome)
		// The denial is DRWA's own, named: the activation entry's refusal,
		// not a refusal of the native contract.
		require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%s: %q", label, outcome)
		after, err := meta.Commit()
		require.NoError(t, err)
		require.Equal(t, before, after, "%s: the denied activation wrote nothing", label)
		for name, value := range kept {
			require.Equal(t, value, a.value(meta, a.planted[name]), "%s: %s", label, name)
		}
		status, _ := a.reached.phaseStatus()
		require.Equal(t, "PENDING", status, "%s: the phase is not completed", label)
	}
	// The control.
	a := qualSP238HActivationNew(t)
	_, err, outcome := a.send()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
}
