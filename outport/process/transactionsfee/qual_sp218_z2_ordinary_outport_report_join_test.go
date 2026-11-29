package transactionsfee

import (
	"testing"

	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/stretchr/testify/require"
)

// No fee calculation or transaction is performed. The report holder only
// groups already-supplied display records, including an empty report and a
// result-only report whose corresponding record is not in this report batch.
func TestQualSP218Z2OrdinaryOutportReportJoin(t *testing.T) {
	t.Parallel()
	first := prepareTransactionsAndScrs(&outportcore.TransactionPool{})
	second := prepareTransactionsAndScrs(&outportcore.TransactionPool{})
	require.NotNil(t, first.txsWithResults)
	require.NotNil(t, first.scrsNoTx)
	require.Empty(t, first.txsWithResults)
	require.Empty(t, first.scrsNoTx)

	record := &outportcore.SCRInfo{SmartContractResult: &smartContractResult.SmartContractResult{
		OriginalTxHash: []byte("previous display"),
	}}
	// An empty report owns its maps even if a local display consumer adds a row.
	first.scrsNoTx["local-note"] = record
	require.Empty(t, second.scrsNoTx)
	require.Empty(t, first.txsWithResults)
	require.Empty(t, second.txsWithResults)

	input := &outportcore.TransactionPool{
		SmartContractResults: map[string]*outportcore.SCRInfo{"display-result": record},
	}
	resultOnly := prepareTransactionsAndScrs(input)
	require.Empty(t, resultOnly.txsWithResults)
	require.Len(t, resultOnly.scrsNoTx, 1)
	require.Same(t, record, resultOnly.scrsNoTx["display-result"])
	require.Len(t, input.SmartContractResults, 1)
	require.Same(t, record, input.SmartContractResults["display-result"])
}
