package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Native gas counters alone are not a retained effect record. Measure
// the refusal's real store work without creating a carrier or admitting
// a holder operation. The existing SP2-79 unit schedule supplies only
// fixture gas amounts; this is not a tariff or funded observation.
func TestQualR50C6MissingCarrierRecordWithNativeReservation(t *testing.T) {
	w := sp279Default(t)
	gas, err := preprocess.NewGasComputation(&economicsmocks.EconomicsHandlerMock{
		ComputeGasLimitCalled: func(tx data.TransactionWithFeeHandler) uint64 { return tx.GetGasLimit() },
	},
		&testscommon.TxTypeHandlerMock{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag))
	require.NoError(t, err)
	available := sp279Total(sp279Old, 1)
	tx := &transaction.Transaction{Value: new(big.Int), GasLimit: available}
	source, _, err := gas.ComputeGasProvidedByTx(0, 0, tx)
	require.NoError(t, err)
	require.Equal(t, available, source)
	effect := []byte("synthetic-c6-unadmitted-effect")
	gas.SetGasProvided(source, effect)
	observed := gas.GasProvided(effect)
	require.Equal(t, available, observed)

	meter, off := sp238Metered(w.store)
	defer off()
	// Native reservation exists but no effect association exists.
	// Neither refusal may create a record, charge a counter or change
	// the committed state. The measurement is repeatable.
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	checkUnchanged := func() {
		t.Helper()
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, entries)
		require.Equal(t, observed, gas.GasProvided(effect))
		require.Equal(t, observed, gas.TotalGasProvided())
		require.Zero(t, gas.GasProvidedAsScheduled(effect))
		require.Zero(t, gas.GasRefunded(effect))
		require.Zero(t, gas.GasPenalized(effect))
		require.Zero(t, gas.TotalGasProvidedAsScheduled())
		require.Zero(t, gas.TotalGasRefunded())
		require.Zero(t, gas.TotalGasPenalized())
	}
	checkUnchanged()
	var baseline sp237Work
	for iteration := 0; iteration < 3; iteration++ {
		work := meter.measure(t, func() error {
			record, e := w.funding.Read("A", effect)
			require.NoError(t, e)
			require.Nil(t, record)
			checkUnchanged()
			result, e := w.funding.Outcome("A", effect, 0, observed)
			require.ErrorIs(t, e, ErrCarrierFunding)
			require.Equal(t, CarrierOutcomeResult{}, result)
			checkUnchanged()
			reservation, e := w.funding.Redrive("A", effect, 0, observed)
			require.ErrorIs(t, e, ErrCarrierFunding)
			require.Nil(t, reservation)
			checkUnchanged()
			return nil
		})
		require.Zero(t, work.Writes)
		if iteration == 0 {
			baseline = work
		} else {
			require.Equal(t, baseline, work)
		}
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, entries)
		require.Equal(t, observed, gas.GasProvided(effect))
		require.Equal(t, observed, gas.TotalGasProvided())
		require.Zero(t, gas.TotalGasRefunded())
		require.Zero(t, gas.TotalGasPenalized())
		t.Logf("C6 missing-record refusal iteration=%d reserved_fixture_gas=%d native_work=%+v", iteration+1, observed, work)
	}
}
