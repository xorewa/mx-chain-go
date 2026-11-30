package vm

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// DEFECTS 84 (row 09) with the SHIPPED activation values (cmd/node/config/
// enableEpochs.toml, which admission accepts unchanged): at an enforced epoch
// SendAlwaysFlag is active, so a failed transaction stays an included failed
// transaction on the DRWA node - the ordinary failure exactly the native
// node's, the regulated denial the native failed-transaction outcome.
func TestQualSP219ED84ShippedValuesKeepTheFailedTransaction(t *testing.T) {
	shipped, err := common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	epochs := shipped.EnableEpochs
	w := &qualSP218SWorld{drwa: qualSP218STxEpochs(t, true, nil, epochs, nil), native: qualSP218STxEpochs(t, false, nil, epochs, nil)}
	qualSP218SWorldSeed(t, w)
	w.epoch(3)
	for _, ctx := range w.both() {
		require.True(t, ctx.EnableEpochsHandler.IsFlagEnabled(common.SendAlwaysFlag))
		require.True(t, ctx.EnableEpochsHandler.IsFlagEnabled(common.SaveToSystemAccountFlag))
	}
	failed := "failed transaction, gas consumed"
	drwa := qualSP218SRun(t, w.drwa, qualSP218STransfer(qualSP218SOrdinary, 1000, 500_000))
	native := qualSP218SRun(t, w.native, qualSP218STransfer(qualSP218SOrdinary, 1000, 500_000))
	require.Equal(t, failed, native.err)
	require.Equal(t, native, drwa, "the ordinary failure is the native one")
	denied := qualSP218SRun(t, w.drwa, qualSP218STransfer(qualSP218SRegulated, 10, 500_000))
	require.Equal(t, failed, denied.err, "the regulated denial is an included failed transaction")
	require.Equal(t, int64(100), qualSP218SToken(t, w.drwa, qualSP218SSender, qualSP218SRegulated))
}
