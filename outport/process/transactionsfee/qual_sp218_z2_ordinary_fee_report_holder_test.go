package transactionsfee

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Verify the ordinary reporting component retains its supplied dependencies.
// No fee calculator, storage accessor, parser, or transaction is invoked.
func TestQualSP218Z2OrdinaryFeeReportHolder(t *testing.T) {
	args := prepareMockArg()
	reporter, err := NewTransactionsFeeProcessor(args)
	require.NoError(t, err)
	require.NotNil(t, reporter)

	require.Same(t, args.TxFeeCalculator, reporter.txFeeCalculator)
	require.Same(t, args.ShardCoordinator, reporter.shardCoordinator)
	require.Same(t, args.ArgsParser, reporter.argsParser)
	require.Same(t, args.EnableEpochsHandler, reporter.enableEpochsHandler)
	require.Equal(t, args.Marshaller, reporter.marshaller)
}
