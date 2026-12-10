package drwa

import (
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Component measurement of the actual native counter owners at quiescent
// boundaries. The input counters are synthetic; neither these values nor
// the observed read duration constitute a workload limit or a tariff.
func TestQualPre10SP267NativeResourceOwnerObservation(t *testing.T) {
	schedule := qualNativeCreateMockGasScheduleNotifier()
	pricing, err := NewGasScheduleCarrierPricing(schedule)
	require.NoError(t, err)
	wire, err := json.Marshal(schedule.LatestGasSchedule())
	require.NoError(t, err)
	digest := sha256.Sum256(wire)
	gas, err := preprocess.NewGasComputation(
		&economicsmocks.EconomicsHandlerMock{}, &testscommon.TxTypeHandlerMock{},
		enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag))
	require.NoError(t, err)
	fees := postprocess.NewFeeAccumulator()

	read := func() NativeResourceAccounting {
		t.Helper()
		start := time.Now()
		observation, err := pricing.ObserveNativeResourceAccounting(gas, fees)
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Equal(t, digest, observation.ScheduleSHA256)
		require.Equal(t, gas.TotalGasProvided(), observation.Provided)
		require.Equal(t, gas.TotalGasProvidedAsScheduled(), observation.ProvidedAsScheduled)
		require.Equal(t, gas.TotalGasRefunded(), observation.Refunded)
		require.Equal(t, gas.TotalGasPenalized(), observation.Penalized)
		require.Equal(t, fees.GetAccumulatedFees(), observation.AccumulatedFees)
		require.Equal(t, fees.GetDeveloperFees(), observation.DeveloperFees)
		t.Logf("native counter observation: schedule=%x provided=%d scheduled=%d refunded=%d penalized=%d fees=%s developer=%s read=%s",
			observation.ScheduleSHA256, observation.Provided, observation.ProvidedAsScheduled,
			observation.Refunded, observation.Penalized, observation.AccumulatedFees, observation.DeveloperFees, elapsed)
		return observation
	}
	initial := read()
	// Distinct, labelled inputs exercise the native owners, not a transaction.
	hash := []byte("synthetic-accounting-sample")
	gas.SetGasProvided(17, hash)
	gas.SetGasProvidedAsScheduled(19, hash)
	gas.SetGasRefunded(2, hash)
	gas.SetGasPenalized(3, hash)
	fees.ProcessTransactionFee(big.NewInt(101), big.NewInt(7), hash)
	populated := read()
	require.Equal(t, uint64(17), populated.Provided)
	require.Equal(t, uint64(19), populated.ProvidedAsScheduled)
	require.Equal(t, uint64(2), populated.Refunded)
	require.Equal(t, uint64(3), populated.Penalized)
	require.Equal(t, big.NewInt(101), populated.AccumulatedFees)
	require.Equal(t, big.NewInt(7), populated.DeveloperFees)
	require.Equal(t, populated, read())

	// Native rollback removes the observed counter contributions. A detached
	// earlier observation remains unchanged and cannot backfill the new read.
	hashes := [][]byte{hash}
	gas.RemoveGasProvided(hashes)
	gas.RemoveGasProvidedAsScheduled(hashes)
	gas.RemoveGasRefunded(hashes)
	gas.RemoveGasPenalized(hashes)
	fees.RevertFees(hashes)
	require.Equal(t, initial, read())
	require.Equal(t, big.NewInt(101), populated.AccumulatedFees)
	require.Equal(t, big.NewInt(7), populated.DeveloperFees)
}
