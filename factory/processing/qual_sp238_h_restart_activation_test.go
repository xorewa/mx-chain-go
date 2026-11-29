package processing

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// restartMetachain commits the metachain's store and replaces the metachain
// NODE by a new one built by the product's factory over that same store:
// a new process components factory, classification owner, system VM, hook,
// processors, pool and lease. Nothing of the old node's memory is carried
// over; what the new node knows it reads from the committed state. The
// world's SET items are set again on the new node exactly as the path sets
// them on the first (identity opened, the block in execution, the consuming
// header's evaluation).
//
// LIMIT: the store object is the same in-memory account store, committed; it
// is not closed and reopened from disk. This is a restart of the node's
// objects over committed state, not a proof of disk persistence.
func (a *qualSP238HActivation) restartMetachain() {
	t := a.t
	t.Helper()
	old := a.reached.lease
	a.reached.endEvaluation()
	_, err := old.node.user.Commit()
	require.NoError(t, err)

	fresh := qualSP238HLeaseNew(t, old.node.user)
	require.NotSame(t, old.node.pcf, fresh.node.pcf)
	require.NotSame(t, old.node.owner, fresh.node.owner)
	identity := qualA77Identity(t)
	unit, err := fresh.node.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(),
		identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	// The block in execution: the consuming header the path left the first
	// node on.
	require.NoError(t, fresh.owners.BeginBlock(a.reached.final.consumer, a.reached.final.consumerHash))
	_, end, err := qualSP224Evaluate(t, fresh.node.hook, a.reached.final.consumer)
	require.NoError(t, err)
	a.reached.lease, a.reached.endEvaluation = fresh, end
}

// K.13 inventory case K35: "Reopen/restoration through activation boundary -
// either the lawful complete canonical activation group or prior registered
// state; failure creates no partial activation". On the factory-built world,
// with the metachain node rebuilt over its committed state (restartMetachain
// and its limit):
//   - restarted BEFORE the activation: the rebuilt node holds the registered
//     state - BootstrapDeny, the phase PENDING with every shard credited -
//     and the issuer's activation then succeeds on it: Active, the genesis
//     body, the current pointer, lifecycle SETUP;
//   - restarted AFTER the activation: the rebuilt node holds the complete
//     activation group, byte for byte what the first node wrote, and a second
//     activation of the same token is denied and writes nothing.
//
// There is no committed state BETWEEN the phase's completion and the
// activation's own records: the activation completes the phase and writes its
// records in one operation of one transaction (activationRecords.go,
// activateFromReadinessOwned), so a node restarts either before both or
// after both. What a failure between those writes leaves is not this test's
// subject (see the write and save fault sweep of the activation in
// process/drwa).
func TestQualSP238MetachainRestartBeforeAndAfterTheActivation(t *testing.T) {
	frame, epoch := drwaBuilders.Frame, drwaBuilders.U64(1)
	keys := func(a *qualSP238HActivation) map[string][]byte {
		token := a.token
		return map[string][]byte{
			"Activation record": []byte(core.ProtectedKeyPrefix + "DRWA@registration@activation@" + string(token)),
			"genesis body":      append([]byte(core.ProtectedKeyPrefix+"DRWA@CEB@"), frame(token, epoch)...),
			"current pointer":   append([]byte(core.ProtectedKeyPrefix+"DRWA@currentCEB@"), frame(token)...),
			"lifecycle":         append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), frame(token)...),
		}
	}
	read := func(a *qualSP238HActivation) map[string][]byte {
		out := map[string][]byte{}
		for name, key := range keys(a) {
			out[name] = a.value(a.reached.lease.node.user, key)
		}
		return out
	}

	// Before the activation.
	a := qualSP238HActivationNew(t)
	registered := read(a)
	require.Equal(t, frame(a.token, a.reached.registered.intentID, []byte("BootstrapDeny")), registered["Activation record"])
	require.Empty(t, registered["genesis body"])
	a.restartMetachain()
	require.Equal(t, registered, read(a), "the rebuilt node holds the registered state")
	status, bitmap := a.reached.phaseStatus()
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{7}, bitmap, "every shard credited, as before the restart")
	last, err, outcome := a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
	require.NoError(t, a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
	activated := read(a)
	require.NotEqual(t, registered["Activation record"], activated["Activation record"])
	require.Equal(t, a.genesis, activated["genesis body"])
	require.Equal(t, frame(epoch, a.hash(a.genesis)), activated["current pointer"])
	require.Equal(t, frame(a.token, epoch, []byte("SETUP")), activated["lifecycle"])
	status, _ = a.reached.phaseStatus()
	require.Equal(t, "COMPLETE", status)

	// After the activation.
	a.restartMetachain()
	require.Equal(t, activated, read(a), "the rebuilt node holds the complete activation group")
	status, _ = a.reached.phaseStatus()
	require.Equal(t, "COMPLETE", status)
	before, err := a.reached.lease.node.user.Commit()
	require.NoError(t, err)
	last, err, outcome = a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.Len(t, outcome, 1, "%q", outcome)
	// The denial is DRWA's own, named: the activation entry's refusal, not a
	// refusal of the native contract.
	require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|DRWA operation refused"),
		"a second activation is denied by the entry: %q", outcome)
	require.NoError(t, a.reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
	after, err := a.reached.lease.node.user.Commit()
	require.NoError(t, err)
	require.Equal(t, before, after, "and writes nothing")
	require.Equal(t, activated, read(a))
}
