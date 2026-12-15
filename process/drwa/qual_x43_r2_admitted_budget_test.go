package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// X65 ADMIT.txt admits these two Q03 native-storage components only. A
// complete carrier tariff and root-start reserve remain separate gates.
func TestC2JRootR2AdmittedEngineeringBudgetBoundary(t *testing.T) {
	require.NoError(t, x43R2WithinStorageBudget(x43R2AckWork, x43R2AckStorageBudget))
	require.ErrorIs(t, x43R2WithinStorageBudget(x43R2AckWork, x43R2AckStorageBudget+1), ErrRootEffectivity,
		"one unit over the admitted all-shard ACK component must refuse qualification")
	require.NoError(t, x43R2WithinStorageBudget(x43R2WriterWork, x43R2WriterStorageBudget))
	require.ErrorIs(t, x43R2WithinStorageBudget(x43R2WriterWork, x43R2WriterStorageBudget+1), ErrRootEffectivity,
		"one unit over the admitted writer-step component must refuse qualification")
}
