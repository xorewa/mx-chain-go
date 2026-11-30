package blockAPI

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/genericMocks"
	"github.com/stretchr/testify/require"
)

// The ordinary public stored-header conversion exposes both time units. This
// local synthetic DTO readback does not establish canonicality or supply an
// evaluated-header context for a DRWA decision.
func TestQualSP224Z6PublicBlockTimeReadback(t *testing.T) {
	const nonce, round, epoch, shard = uint64(11), uint64(23), uint32(7), uint32(1)
	for _, tc := range []struct {
		name            string
		raw             uint64
		modern          bool
		seconds, millis int64
	}{
		{name: "seconds", raw: 314, seconds: 314, millis: 314000},
		{name: "milliseconds", raw: 314159, modern: true, seconds: 314, millis: 314159},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags := func(t *testing.T) *enableEpochsHandlerMock.EnableEpochsHandlerStub {
				return &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, queriedEpoch uint32) bool {
					if flag == common.SupernovaFlag {
						require.Equal(t, epoch, queriedEpoch)
						return tc.modern
					}
					return false
				}}
			}
			check := func(t *testing.T, got *api.Block, hash []byte, wantShard uint32) {
				t.Helper()
				require.Equal(t, tc.seconds, got.Timestamp)
				require.Equal(t, tc.millis, got.TimestampMs)
				require.Equal(t, nonce, got.Nonce)
				require.Equal(t, round, got.Round)
				require.Equal(t, epoch, got.Epoch)
				require.Equal(t, wantShard, got.Shard)
				require.Equal(t, hex.EncodeToString(hash), got.Hash)
				wire, err := json.Marshal(got)
				require.NoError(t, err)
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(wire, &fields))
				var seconds, millis int64
				require.NoError(t, json.Unmarshal(fields["timestamp"], &seconds))
				require.NoError(t, json.Unmarshal(fields["timestampMs"], &millis))
				require.Equal(t, tc.seconds, seconds)
				require.Equal(t, tc.millis, millis)
			}
			t.Run("shard", func(t *testing.T) {
				hash := bytes.Repeat([]byte{0x41}, 32)
				store := genericMocks.NewStorerMock()
				processor := createMockShardAPIProcessor(shard, hash, store, false, true)
				processor.enableEpochsHandler = flags(t)
				header := &block.Header{Nonce: nonce, Round: round, Epoch: epoch, ShardID: shard, TimeStamp: tc.raw,
					AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)}
				wire, err := json.Marshal(header)
				require.NoError(t, err)
				require.NoError(t, store.Put(hash, wire))
				require.NoError(t, store.Put(mock.NewNonceHashConverterMock().ToByteSlice(nonce), hash))
				got, err := processor.GetBlockByHash(hash, api.BlockQueryOptions{})
				require.NoError(t, err)
				check(t, got, hash, shard)
			})
			t.Run("metachain", func(t *testing.T) {
				hash := bytes.Repeat([]byte{0x42}, 32)
				store := genericMocks.NewStorerMock()
				processor := createMockMetaAPIProcessor(hash, store, false, true)
				processor.enableEpochsHandler = flags(t)
				header := &block.MetaBlock{Nonce: nonce, Round: round, Epoch: epoch, TimeStamp: tc.raw,
					AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0), AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}
				wire, err := json.Marshal(header)
				require.NoError(t, err)
				require.NoError(t, store.Put(hash, wire))
				require.NoError(t, store.Put(mock.NewNonceHashConverterMock().ToByteSlice(nonce), hash))
				got, err := processor.GetBlockByHash(hash, api.BlockQueryOptions{})
				require.NoError(t, err)
				check(t, got, hash, core.MetachainShardId)
			})
		})
	}
}
