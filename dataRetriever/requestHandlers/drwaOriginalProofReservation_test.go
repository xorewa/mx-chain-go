package requestHandlers

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/mock"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationReleasesFencedProofReservation(t *testing.T) {
	var work common.StartupWork
	work.Fence()
	requested := false
	owner, err := NewResolverRequestHandler(
		createRequestersFinderStubThatShouldNotBeCalled(t),
		&mock.RequestedItemsHandlerStub{HasCalled: func(string) bool { requested = true; return false }},
		&mock.WhiteListHandlerStub{}, 20, 0, time.Second, time.Millisecond,
	)
	require.NoError(t, err)
	owner.SetStartupWork(&work)
	owner.RequestEquivalentProofByNonceForEpoch(core.MetachainShardId, 8, 2)
	work.Wait()
	require.Empty(t, owner.inFlightProofsByNonce)
	require.False(t, requested)
	key := common.GetEquivalentProofNonceShardKey(8, core.MetachainShardId)
	require.True(t, owner.reserveProofByNonceRequest(key), "the dropped request must not retain the reservation")
}
