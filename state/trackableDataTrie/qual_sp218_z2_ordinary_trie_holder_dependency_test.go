package trackableDataTrie_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z2OrdinaryTrieHolderMissingCollector(t *testing.T) {
	t.Parallel()

	holder, err := trackableDataTrie.NewTrackableDataTrie(
		[]byte("ordinary-holder"),
		&hashingMocks.HasherMock{},
		&marshallerMock.MarshalizerMock{},
		&enableEpochsHandlerMock.EnableEpochsHandlerStub{},
		nil,
	)
	require.ErrorIs(t, err, state.ErrNilStateAccessesCollector)
	require.Nil(t, holder)
}
