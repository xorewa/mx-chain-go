package hooks_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// Local ordinary header readback across producer reconstruction and successive
// operations. The serialized headers are fixture inputs, not a checkpoint,
// persisted validator state, or proof of canonical restart or DRWA admission.
func TestQualSP224OrdinaryHeaderReconstruction(t *testing.T) {
	type reading struct {
		seconds, milliseconds, round, nonce uint64
		epoch                               uint32
	}
	for _, tc := range []struct {
		name          string
		first, second data.HeaderHandler
		newHeader     func() data.HeaderHandler
		wantFirst     reading
		wantSecond    reading
	}{
		{
			"shard legacy",
			&block.Header{Epoch: 9, Round: 71, Nonce: 42, TimeStamp: 1234},
			&block.Header{Epoch: 9, Round: 72, Nonce: 43, TimeStamp: 1236},
			func() data.HeaderHandler { return &block.Header{} },
			reading{1234, 1234000, 71, 42, 9}, reading{1236, 1236000, 72, 43, 9},
		},
		{
			"meta legacy",
			&block.MetaBlock{Epoch: 9, Round: 71, Nonce: 42, TimeStamp: 1234},
			&block.MetaBlock{Epoch: 9, Round: 72, Nonce: 43, TimeStamp: 1236},
			func() data.HeaderHandler { return &block.MetaBlock{} },
			reading{1234, 1234000, 71, 42, 9}, reading{1236, 1236000, 72, 43, 9},
		},
		{
			"shard v3",
			&block.HeaderV3{Epoch: 10, Round: 81, Nonce: 52, TimestampMs: 1234567},
			&block.HeaderV3{Epoch: 10, Round: 82, Nonce: 53, TimestampMs: 1234999},
			func() data.HeaderHandler { return &block.HeaderV3{} },
			reading{1234, 1234567, 81, 52, 10}, reading{1234, 1234999, 82, 53, 10},
		},
		{
			"meta v3",
			&block.MetaBlockV3{Epoch: 10, Round: 81, Nonce: 52, TimestampMs: 1234567},
			&block.MetaBlockV3{Epoch: 10, Round: 82, Nonce: 53, TimestampMs: 1234999},
			func() data.HeaderHandler { return &block.MetaBlockV3{} },
			reading{1234, 1234567, 81, 52, 10}, reading{1234, 1234999, 82, 53, 10},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec := &marshal.GogoProtoMarshalizer{}
			encoded, err := codec.Marshal(tc.first)
			require.NoError(t, err)
			reconstructed := tc.newHeader()
			require.NoError(t, codec.Unmarshal(reconstructed, encoded))
			reencoded, err := codec.Marshal(reconstructed)
			require.NoError(t, err)
			require.Equal(t, encoded, reencoded)

			newHook := func() *hooks.BlockChainHookImpl {
				args := createMockBlockChainHookArgs()
				flags, err := enablers.NewEnableEpochsHandler(config.EnableEpochs{SupernovaEnableEpoch: 10}, &epochNotifier.EpochNotifierStub{})
				require.NoError(t, err)
				args.EnableEpochsHandler = flags
				hook, err := hooks.NewBlockChainHookImpl(args)
				require.NoError(t, err)
				return hook
			}
			read := func(hook *hooks.BlockChainHookImpl) reading {
				return reading{hook.CurrentTimeStamp(), hook.CurrentTimeStampMs(), hook.CurrentRound(), hook.CurrentNonce(), hook.CurrentEpoch()}
			}
			installFirst := func(hook *hooks.BlockChainHookImpl, header data.HeaderHandler) {
				require.NoError(t, hook.SetEpochStartHeader(header))
				require.NoError(t, hook.SetCurrentHeader(header))
			}

			first := newHook()
			installFirst(first, tc.first)
			before := read(first)
			require.Equal(t, tc.wantFirst, before)
			require.NoError(t, first.Close())

			next := newHook()
			t.Cleanup(func() { require.NoError(t, next.Close()) })
			installFirst(next, reconstructed)
			require.Equal(t, before, read(next))
			require.NoError(t, next.SetCurrentHeader(tc.second))
			require.Equal(t, tc.wantSecond, read(next))
			require.Equal(t, tc.wantFirst.milliseconds, next.EpochStartBlockTimeStampMs())

			// Ordinary nil header handling leaves both readback values intact.
			require.ErrorIs(t, next.SetCurrentHeader(nil), hooks.ErrNilCurrentHeader)
			require.Equal(t, tc.wantSecond, read(next))
			require.Equal(t, tc.wantFirst.milliseconds, next.EpochStartBlockTimeStampMs())
		})
	}
}
