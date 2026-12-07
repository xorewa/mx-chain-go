package shared

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

func TestQualR22PublicSCRSubjectUsesExplicitFields(t *testing.T) {
	subject, err := ObservationSubjectFromPublicSCR(nil)
	require.NoError(t, err)
	require.Nil(t, subject)
	hash, original := strings.Repeat("12", 32), strings.Repeat("34", 32)
	subject, err = ObservationSubjectFromPublicSCR(&transaction.ApiSmartContractResult{Hash: hash, OriginalTxHash: original})
	require.NoError(t, err)
	require.NotNil(t, subject)
	require.Equal(t, ObservationHash(hash), *subject.TransactionHash)
	require.Equal(t, ObservationHash(original), *subject.OriginalTransactionHash)
	subject, err = ObservationSubjectFromPublicSCR(&transaction.ApiSmartContractResult{})
	require.NoError(t, err)
	require.Nil(t, subject)
}
