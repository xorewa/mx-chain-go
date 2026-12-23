package drwa

import (
	"math"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY08SyntheticRecipientFundingPartition(t *testing.T) {
	// Every number here is a synthetic fixture, not a production tariff.
	plan := recipientGasPlan{gate: 10, queue: 5, evaluation: 4, evaluations: 2, outcome: 8, completion: 7}
	retained, err := plan.retained(100)
	require.NoError(t, err)
	require.Equal(t, uint64(85), retained)
	require.Equal(t, uint64(100), plan.gate+plan.queue+retained)
	require.GreaterOrEqual(t, retained, plan.evaluation*plan.evaluations+plan.outcome+plan.completion)
	_, err = plan.retained(37)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "an already debited underfunding cannot be public")
	plan.evaluation, plan.evaluations = math.MaxUint64, 2
	_, err = plan.retained(math.MaxUint64)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	plan.evaluation, plan.evaluations = 4, 2
	plan.outcome = math.MaxUint64
	_, err = plan.retained(math.MaxUint64)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
