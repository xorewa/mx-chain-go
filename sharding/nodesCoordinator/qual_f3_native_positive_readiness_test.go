package nodesCoordinator

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Normal native registry readiness: freshly generated validator public keys,
// actual native registry serialization and storage, and a new coordinator
// restoring both epochs. This is not a full node's network/bootstrap run.
func TestQualF3NativeGeneratedRegistryPositive(t *testing.T) {
	args := createArguments()
	args.NbShards = 3
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	args.Hasher = blake2b.NewBlake2b()
	cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1})
	require.NoError(t, err)
	args.BootStorer, err = storageunit.NewStorageUnit(cache, database.NewMemDB())
	require.NoError(t, err)
	args.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		GetActivationEpochCalled: func(flag core.EnableEpochFlag) uint32 {
			if flag == common.StakingV4Step2Flag {
				return stakingV4Epoch
			}
			return 0
		},
	}
	keyGen := signing.NewKeyGenerator(mcl.NewSuiteBLS12())
	eligibleCount := len(args.EligibleNodes[0])
	waitingCount := len(args.WaitingNodes[0])
	generate := func(count int) map[uint32][]Validator {
		t.Helper()
		out := make(map[uint32][]Validator)
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			for i := 0; i < count; i++ {
				_, pub := keyGen.GeneratePair()
				raw, err := pub.ToByteArray()
				require.NoError(t, err)
				validator, err := NewValidator(raw, 1, uint32(i))
				require.NoError(t, err)
				out[shard] = append(out[shard], validator)
			}
		}
		return out
	}
	args.EligibleNodes = generate(eligibleCount)
	args.WaitingNodes = generate(waitingCount)
	args.SelfPublicKey = args.EligibleNodes[0][0].PubKey()
	fresh, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, fresh.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	verify := func(c *indexHashedNodesCoordinator, epoch uint32, expected map[uint32][]Validator) {
		t.Helper()
		for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
			got, getErr := c.GetAllEligibleValidatorsPublicKeysForShard(epoch, shard)
			require.NoError(t, getErr)
			want := make([]string, 0, len(expected[shard]))
			for _, validator := range expected[shard] {
				want = append(want, string(validator.PubKey()))
			}
			require.ElementsMatch(t, want, got)
			for _, key := range got {
				// The native key decoder accepts the returned set. No secret
				// material is retained, printed, or read from a live package.
				_, decodeErr := keyGen.PublicKeyFromByteArray([]byte(key))
				require.NoError(t, decodeErr)
			}
		}
	}
	verify(fresh, 0, args.EligibleNodes)

	// Native normal epoch registry from a second generated valid set.
	// Assemble the two exported registry epochs, not a synthetic proof.
	currArgs := args
	currArgs.EligibleNodes = generate(eligibleCount)
	currArgs.WaitingNodes = generate(waitingCount)
	current, err := NewIndexHashedNodesCoordinator(currArgs)
	require.NoError(t, err)
	registry := &NodesCoordinatorRegistry{CurrentEpoch: 1, EpochsConfig: map[string]*EpochValidators{
		"0": epochNodesConfigToEpochValidators(fresh.nodesConfig[0]),
		"1": epochNodesConfigToEpochValidators(current.nodesConfig[0]),
	}}
	encoded, err := args.NodesCoordinatorRegistryFactory.GetRegistryData(registry, 1)
	require.NoError(t, err)
	decoded, err := args.NodesCoordinatorRegistryFactory.CreateNodesCoordinatorRegistry(encoded)
	require.NoError(t, err)
	require.NoError(t, fresh.InstallDRWABootstrapSets(decoded, 1, args.NbShards, core.MetachainShardId))
	verify(fresh, 0, args.EligibleNodes)
	verify(fresh, 1, currArgs.EligibleNodes)

	key := []byte("native-positive-registry")
	require.NoError(t, fresh.saveState(key, 1))
	restart, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, restart.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	require.NoError(t, restart.LoadState(key))
	verify(restart, 0, args.EligibleNodes)
	verify(restart, 1, currArgs.EligibleNodes)

	ordinary, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, ordinary.LoadState(key))
	verify(ordinary, 0, args.EligibleNodes)
	verify(ordinary, 1, currArgs.EligibleNodes)
}
