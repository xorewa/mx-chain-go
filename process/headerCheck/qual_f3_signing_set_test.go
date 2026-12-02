package headerCheck

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualF3NativeSigningSetReadiness(t *testing.T) {
	other := errors.New("native lookup refused")
	for _, tc := range []struct {
		name         string
		keys         []string
		lookup, want error
	}{
		{"present", []string{"native eligible key"}, nil, nil},
		{"absent epoch", nil, nodesCoordinator.ErrEpochNodesConfigDoesNotExist, vm.ErrDRWAValidatorSetUnavailable},
		{"empty shard", nil, nil, vm.ErrDRWAValidatorSetUnavailable},
		{"other error", nil, other, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hsv := &HeaderSigVerifier{nodesCoordinator: &shardingMocks.NodesCoordinatorStub{
				GetAllEligibleValidatorsPublicKeysForShardCalled: func(epoch, shard uint32) ([]string, error) {
					require.EqualValues(t, 1, epoch)
					require.EqualValues(t, core.MetachainShardId, shard)
					return tc.keys, tc.lookup
				},
			}}
			err := hsv.RequireDRWASigningSet(1, core.MetachainShardId)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
			if tc.lookup != nil {
				require.ErrorIs(t, err, tc.lookup)
			}
		})
	}
}
