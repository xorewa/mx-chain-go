package storageBootstrap

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Independent validator test (SP2-59 V-2, not producer work). Upstream
// storage bootstrap is the only component the design (D5) relies on to set
// the user and peer tries of a persisted genesis-epoch restart that skips the
// genesis rerun. These cases show what upstream LoadFromStorage does in the
// genesis epoch, where an upstream node always has the rerun's state already.
func valSP259ShardBootstrapper(t *testing.T, highestRound int64, get func(int64) (bootstrapStorage.BootstrapData, error),
	genesis data.HeaderHandler, revert func(data.HeaderHandler, []byte) error) *shardStorageBootstrapper {
	t.Helper()
	args := createMockShardStorageBootstrapperArgs()
	args.BootStorer = &mock.BoostrapStorerMock{
		GetHighestRoundCalled: func() int64 { return highestRound },
		GetCalled:             get,
		SaveLastRoundCalled:   func(int64) error { return nil },
	}
	args.ForkDetector = &mock.ForkDetectorMock{RestoreToGenesisCalled: func() {}}
	args.BlockProcessor = &testscommon.BlockProcessorStub{RevertStateToBlockCalled: revert}
	args.ChainHandler = &testscommon.ChainHandlerStub{GetGenesisHeaderCalled: func() data.HeaderHandler { return genesis }}
	bootstrapper, err := NewShardStorageBootstrapper(ArgsShardStorageBootstrapper{ArgsBaseStorageBootstrapper: args})
	require.NoError(t, err)
	return bootstrapper
}

func TestValSP259GenesisEpochBootstrapBeforeFirstBlockRestoresNoState(t *testing.T) {
	genesis := &block.Header{Nonce: 0, Round: 0, RootHash: []byte("captured genesis root"), ChainID: []byte("1")}
	reverts := 0
	revert := func(data.HeaderHandler, []byte) error { reverts++; return nil }
	gets := 0
	get := func(int64) (bootstrapStorage.BootstrapData, error) {
		gets++
		return bootstrapStorage.BootstrapData{}, errors.New("unexpected boot record read")
	}
	// A node stopped in the genesis epoch before it committed any block:
	// the highest boot round is not above the genesis round.
	for _, highest := range []int64{0, int64(genesis.Round)} {
		bootstrapper := valSP259ShardBootstrapper(t, highest, get, genesis, revert)
		err := bootstrapper.LoadFromStorage()
		require.ErrorIs(t, err, process.ErrNotEnoughValidBlocksInStorage)
	}
	require.Zero(t, reverts, "upstream bootstrap does not set the tries to the genesis roots on this path")
	require.Zero(t, gets)
}

func TestValSP259GenesisEpochBootstrapRestoreToGenesisHidesRevertFailure(t *testing.T) {
	genesis := &block.Header{Nonce: 0, Round: 0, RootHash: []byte("captured genesis root"), ChainID: []byte("1")}
	corrupt := func(int64) (bootstrapStorage.BootstrapData, error) {
		return bootstrapStorage.BootstrapData{}, errors.New("synthetic unreadable boot record")
	}
	results := make(map[string]error)
	for name, revertErr := range map[string]error{"revert succeeds": nil, "revert fails": errors.New("synthetic missing genesis trie nodes")} {
		var reverted []byte
		reverts := 0
		bootstrapper := valSP259ShardBootstrapper(t, 5, corrupt, genesis, func(header data.HeaderHandler, root []byte) error {
			reverts++
			reverted = root
			return revertErr
		})
		results[name] = bootstrapper.LoadFromStorage()
		require.Equal(t, 1, reverts, name)
		require.Equal(t, genesis.RootHash, reverted, name)
	}
	require.ErrorIs(t, results["revert succeeds"], process.ErrNotEnoughValidBlocksInStorage)
	require.Equal(t, results["revert succeeds"], results["revert fails"],
		"a failed revert to the genesis roots is not distinguishable by the caller")
}
