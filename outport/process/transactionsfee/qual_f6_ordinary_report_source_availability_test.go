package transactionsfee

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Local report dependency availability. No transaction is parsed or run.
func TestQualF6OrdinaryReportSourceAvailability(t *testing.T) {
	args := prepareMockArg()
	args.PubKeyConverter = &testscommon.PubkeyConverterStub{}
	report, err := NewTransactionsFeeProcessor(args)
	require.Error(t, err)
	require.Nil(t, report)
	require.True(t, report.IsInterfaceNil())

	args.PubKeyConverter = pubKeyConverter
	report, err = NewTransactionsFeeProcessor(args)
	require.NoError(t, err)
	require.False(t, report.IsInterfaceNil())
}
