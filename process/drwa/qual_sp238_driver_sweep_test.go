package drwa

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// Owner decision 77, the standing sweep for the registration's five driver
// operations (DRWAOpenRegistrationReadiness, DRWAAcknowledgeAdminEffect,
// DRWARedriveAdminEffect, DRWARedriveRegistryDelta,
// DRWAInstallProgramAuthority), installed on the node as the factory installs
// them: no content of a transaction of any account may end in the fatal
// class. Each case runs through the real processor on the joined world — a
// registered token whose member every shard acknowledged and whose readiness
// effects are open, applied and acknowledged, the state in which these
// operations have real records to act on — and must be a denial that sends
// nothing to a shard. The operations fund and re-spend carriers inside their
// own writes; the gas cases put each exact-shaped call at gas limits around
// and far below what such a write needs.
func TestQualSP238NoRegistrationDriverContentEndsInTheFatalClass(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	w, c := j.e.r.w, j.chain
	w.confirmEpoch()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	w.candidate.drivers = c.drivers

	token := hexEncode(j.e.token)
	other := hexEncode([]byte("OTHER-abcdef"))
	effect := hexEncode(qualA38Hash([]byte("an effect this node does not hold")))
	shapes := sp238SweepShapes()
	shapes["the token alone"] = "%s@" + token
	shapes["the token twice"] = "%s@" + token + "@" + token
	shapes["the token and a shard"] = "%s@" + token + "@00000001"
	shapes["the token and a shard the network has not"] = "%s@" + token + "@00000003"
	shapes["the token and a short shard"] = "%s@" + token + "@01"
	shapes["another token"] = "%s@" + other
	shapes["another token and a shard"] = "%s@" + other + "@00000000"
	shapes["an unknown effect and a leg"] = "%s@" + effect + "@00000000"
	shapes["an unknown effect, a leg and evidence"] = "%s@" + effect + "@00000000@" + hexEncode([]byte("evidence"))
	shapes["an unknown effect, a leg outside the network and evidence"] = "%s@" + effect + "@000000ff@" + hexEncode([]byte("evidence"))
	shapes["the token and two materials"] = "%s@" + token + "@" + hexEncode([]byte("material")) + "@" + hexEncode([]byte("material"))
	sent := len(w.results())
	nothingSent := func(label string) {
		// The only result a refused call may hand on is the return of its
		// own value to its sender.
		for _, result := range w.results()[sent:] {
			require.Equal(t, bytes.Repeat([]byte{0x5d}, 32), result.GetRcvAddr(), label)
			require.False(t, bytes.Contains(result.GetData(), []byte("DRWA")), label)
		}
		sent = len(w.results())
	}
	cases := 0
	for _, function := range RegistrationDriverFunctionNames() {
		for shape, format := range shapes {
			for _, value := range []int64{0, 1, 1000} {
				data := strings.ToLower(function) + "@" + token
				if format != "" {
					data = fmt.Sprintf(format, function)
				}
				label := fmt.Sprintf("%s / %s / value %d", function, shape, value)
				code, runErr := j.driveRaw(t, data, value)
				sp238Denied(t, label, code, runErr)
				nothingSent(label)
				cases++
			}
		}
	}
	// Gas: the exact-shaped calls on the token at gas limits from the least a
	// transaction of this size may carry upwards. Whatever each does, none
	// ends in the fatal class, and a call that is not accepted sends nothing.
	for _, function := range RegistrationDriverFunctionNames() {
		for _, arguments := range [][][]byte{{j.e.token}, {j.e.token, {0, 0, 0, 0}}, {j.e.token, {0, 0, 0, 2}}} {
			for _, gas := range []uint64{1, 100, 1_000, 10_000, 50_000, 100_000, 189_448, 500_000, 1_000_000} {
				label := fmt.Sprintf("%s / %d arguments / gas %d", function, len(arguments), gas)
				code, _, runErr := j.drive(t, gas, function, arguments...)
				sp238NotFatal(t, label, code, runErr)
				cases++
			}
		}
	}
	require.Equal(t, 5*(len(shapes)*3+27), cases)

	// Not vacuous: the calls reach the installed drivers. The readiness
	// operation asks the node's own record for the token's family before it
	// refuses the repeat; on a node without the drivers nothing asks.
	asked := c.families.asked
	require.NotZero(t, asked, "the sweep's readiness calls reached the driver")
	code, runErr := j.driveRaw(t, RegistrationReadinessFunctionName+"@"+token, 0)
	sp238Denied(t, "the readiness of a token whose readiness is open", code, runErr)
	require.Greater(t, c.families.asked, asked)
	asked = c.families.asked
	w.candidate.drivers = nil
	code, runErr = j.driveRaw(t, RegistrationReadinessFunctionName+"@"+token, 0)
	sp238Denied(t, "the same call on a node without the drivers", code, runErr)
	require.Equal(t, asked, c.families.asked)
	t.Logf("%d transactions", cases)
}

// sp238NotFatal requires that an outcome, accepted or not, is not the fatal
// class.
func sp238NotFatal(t *testing.T, label string, code vmcommon.ReturnCode, err error) {
	t.Helper()
	assert.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
	assert.NotEqual(t, vmcommon.ExecutionFailed, code, label)
	if err != nil {
		assert.ErrorIs(t, err, process.ErrTransactionNotExecutable, label)
	}
}
