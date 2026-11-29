package transactionsfee

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinaryFeeReportMissingDisplayDependency(t *testing.T) {
	t.Parallel()
	args := prepareMockArg()
	args.PubKeyConverter = nil
	reporter, err := NewTransactionsFeeProcessor(args)
	require.ErrorIs(t, err, core.ErrNilPubkeyConverter)
	require.Nil(t, reporter)
}
