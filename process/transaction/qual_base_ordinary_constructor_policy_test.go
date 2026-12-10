package transaction_test

import (
	"bytes"
	"testing"

	txproc "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

type baseOrdinaryConstructorProcessor struct {
	*testscommon.SCProcessorMock
	queries int
}

func (p *baseOrdinaryConstructorProcessor) DRWAOriginalSelectorsConfigured() bool {
	p.queries++
	return false
}

func TestQualBaseOrdinaryConstructorPolicy(t *testing.T) {
	args := createArgsForTxProcessor()
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	root, err := accounts.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := accounts.JournalLen()
	args.Accounts = accounts
	source := &baseOrdinaryConstructorProcessor{SCProcessorMock: &testscommon.SCProcessorMock{}}
	args.ScProcessor = source
	processor, err := txproc.NewTxProcessor(args)
	require.NoError(t, err)
	require.NotNil(t, processor)
	require.Equal(t, 1, source.queries)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, accounts.JournalLen())
}
