package process

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	genesisMock "github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/stretchr/testify/require"
)

// The existing genesis creator lifecycle suite is excluded by its inherited
// !race build tag. Exercise the ordinary empty-header projection directly,
// with no state or deployment and without changing those inherited tests.
func TestQualSP218OrdinaryEmptyGenesisHeaderReadback(t *testing.T) {
	for _, numberOfShards := range []uint32{1, 3} {
		holder := &genesisBlockCreator{
			arg: ArgsGenesisBlockCreator{
				GenesisTime:         1234,
				GenesisRound:        17,
				GenesisNonce:        23,
				GenesisEpoch:        5,
				StartEpochNum:       6,
				SmartContractParser: &genesisMock.SmartContractParserStub{},
				ShardCoordinator:    &genesisMock.ShardCoordinatorMock{NumOfShards: numberOfShards},
			},
		}
		headers, err := holder.CreateGenesisBlocks()
		require.NoError(t, err)
		require.Len(t, headers, int(numberOfShards)+1)
		expectedMeta := &block.MetaBlock{Round: 17, Nonce: 23, Epoch: 5, TimeStamp: 1234}
		require.Equal(t, expectedMeta, headers[core.MetachainShardId])
		for shard := uint32(0); shard < numberOfShards; shard++ {
			expected := &block.Header{Round: 17, Nonce: 23, Epoch: 5, TimeStamp: 1234, ShardID: shard}
			require.Equal(t, expected, headers[shard])
		}
	}
}
