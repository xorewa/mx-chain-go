package drwa

import (
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// E.20.5, obligation O2, on the installed path (SP2-38), and the rule-A
// question it raised (owner decision 77): the native creation - the protected
// registration's unset of the burn-for-all role included - runs inside the
// lease's journal, after the request's read-only checks, which cannot foresee
// the native gas. MEASURED, through the real transaction preprocessor (Lane
// T's block world, its gas schedule's costs all 1): every registration whose
// gas limit is valid but short of the native creation's needs - the limit
// just below the one that registers included, which runs out at the
// creation's last charge, the unset's ESDTOperations (component:
// TestQualSP238ETheRegistrationsBurnNormalizationOutOfGasRefusesItWhole) - is
// an ORDINARY DENIAL: no processing error, never the fatal class, the
// "out of gas" result handed on, the intent still OPEN, no token, and the
// ordinary transaction after it executes. The first limit that registers is
// found by the sweep, not pinned.
func TestQualSP238ERegistrationOutOfGasIsAnOrdinaryDenial(t *testing.T) {
	type outcome struct {
		registered bool
		count      uint64
		intent     string
	}
	run := func(gas uint64) (o outcome) {
		b := lanetBlockBuild(t, func(b *lanetBlock) {
			tx, receipt, hash := b.bw.sign(lanetRegistrationData(b.r, nil), big.NewInt(1000), gas, 0, false)
			b.entries = append(b.entries, lanetBlockEntry{"1 registration", tx, receipt, hash})
		})
		res := b.run(t, 1)
		require.Empty(t, res.Err, "gas %d: no processing error", gas)
		require.False(t, res.IsDRWA, "gas %d: never the fatal class", gas)
		require.Equal(t, 1, res.Index, "gas %d: the whole miniblock", gas)
		require.Equal(t, "successor (transferOwnership executed)", res.AAAOwner, "gas %d", gas)
		o.count, o.intent, o.registered = res.RegistryCount, res.IntentStatus, res.RegistryCount == 1
		return o
	}
	// The transaction's own minimum gas for the registration's data, as the
	// node's economics computes it: no lower limit is a transaction.
	probe := lanetBlockBuild(t, func(*lanetBlock) {})
	minimum := lanetMetaOf(t, probe.bw.w).econ.ComputeGasLimit(&nativeTx.Transaction{Data: lanetRegistrationData(probe.r, nil)})
	// From the minimum up to the first limit that registers.
	first, denied := uint64(0), 0
	for gas := minimum; gas <= minimum+2_000 && first == 0; gas++ {
		o := run(gas)
		if o.registered {
			first = gas
			require.Equal(t, "CONSUMED", o.intent)
			break
		}
		require.Zero(t, o.count, "gas %d: no token", gas)
		require.Equal(t, "OPEN", o.intent, "gas %d: the intent stays OPEN", gas)
		denied++
	}
	t.Logf("SP2-38_REGISTRATION_GAS the transaction's minimum %d; first registering limit %d; %d valid limits below it denied", minimum, first, denied)
	require.NotZero(t, first, "the sweep reaches a limit that registers")
	require.Positive(t, denied, "the sweep crosses the native creation's boundary")
}
