package common_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	nodeErrors "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// Actual local native cache and protobuf codec, with detached ordinary
// metadata records only. No block, result, transaction, or log is executed.
func TestQualF2SP218OrdinaryNativeCachedMetadataReadback(t *testing.T) {
	cacher, err := cache.NewLRUCache(16)
	require.NoError(t, err)
	codec := &marshal.GogoProtoMarshalizer{}
	firstKey, secondKey := []byte("ordinary-one"), []byte("ordinary-two")
	headerKey := []byte("ordinary-header")
	first := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 1}
	second := &block.MiniBlock{SenderShardID: 2, ReceiverShardID: 2}

	for _, item := range []struct {
		key   []byte
		value *block.MiniBlock
	}{{firstKey, first}, {secondKey, second}} {
		wire, wireErr := codec.Marshal(item.value)
		require.NoError(t, wireErr)
		cacher.Put(item.key, wire, len(wire))
	}
	detached := &block.ExecutionResult{MiniBlockHeaders: []block.MiniBlockHeader{
		{Hash: firstKey}, {Hash: secondKey},
	}}
	body, err := common.GetCachedBody(cacher, codec, detached)
	require.NoError(t, err)
	require.Equal(t, &block.Body{MiniBlocks: []*block.MiniBlock{first, second}}, body)
	require.NotSame(t, first, body.MiniBlocks[0])
	require.NotSame(t, second, body.MiniBlocks[1])

	// A separate native typed metadata read keeps the provided record order.
	typed := []*block.MiniBlock{second, first}
	cacher.Put(headerKey, typed, 0)
	typedRead, err := common.GetCachedMbs(cacher, codec, headerKey)
	require.NoError(t, err)
	require.Equal(t, typed, typedRead)

	// Absence of a later ordinary cached record cannot yield a partial body.
	cacher.Remove(secondKey)
	body, err = common.GetCachedBody(cacher, codec, detached)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	require.Nil(t, body)
	cacher.Remove(headerKey)
	typedRead, err = common.GetCachedMbs(cacher, codec, headerKey)
	require.ErrorIs(t, err, common.ErrMissingMiniBlock)
	require.Nil(t, typedRead)
}

// Existing ordinary log and header display records are data, not inputs to
// execution. Each actual native cache reader uses its own existing key.
func TestQualF2SP218OrdinaryNativeCachedReportReadback(t *testing.T) {
	cacher, err := cache.NewLRUCache(8)
	require.NoError(t, err)
	headerKey := []byte("ordinary-header")
	logKey := common.PrepareLogEventsKey(headerKey)
	gasKey := common.PrepareHeaderGasDataKey(headerKey)
	require.NotEqual(t, logKey, gasKey)

	logs := []data.LogDataHandler{&transaction.LogData{
		TxHash: "ordinary-report-label",
		Log: &transaction.Log{Events: []*transaction.Event{{
			Identifier: []byte("ordinary-display"), Topics: [][]byte{[]byte("caption")},
			Data: []byte("example"),
		}}},
	}}
	gas := &outport.HeaderGasConsumption{GasRefunded: 13}
	cacher.Put(logKey, logs, 0)
	cacher.Put(gasKey, gas, 0)
	readLogs, err := common.GetCachedLogs(cacher, headerKey)
	require.NoError(t, err)
	require.Equal(t, logs, readLogs)
	readGas, err := common.GetCacheHeaderGasData(cacher, headerKey)
	require.NoError(t, err)
	require.Equal(t, gas, readGas)

	cacher.Remove(logKey)
	readLogs, err = common.GetCachedLogs(cacher, headerKey)
	require.ErrorIs(t, err, common.ErrMissingCachedLogs)
	require.Nil(t, readLogs)
	readGas, err = common.GetCacheHeaderGasData(cacher, headerKey)
	require.NoError(t, err)
	require.Equal(t, gas, readGas)
	cacher.Remove(gasKey)
	readGas, err = common.GetCacheHeaderGasData(cacher, headerKey)
	require.ErrorIs(t, err, common.ErrMissingHeaderGasData)
	require.Nil(t, readGas)
}

// Unavailable local cache dependency reports the existing ordinary error.
func TestQualF2SP218OrdinaryNativeCachedReportUnavailable(t *testing.T) {
	codec := &marshal.GogoProtoMarshalizer{}
	headerKey := []byte("ordinary-header")
	logs, err := common.GetCachedLogs(nil, headerKey)
	require.ErrorIs(t, err, nodeErrors.ErrNilCacher)
	require.Nil(t, logs)
	meta, err := common.GetCachedMbs(nil, codec, headerKey)
	require.ErrorIs(t, err, nodeErrors.ErrNilCacher)
	require.Nil(t, meta)
	body, err := common.GetCachedBody(nil, codec, &block.ExecutionResult{})
	require.ErrorIs(t, err, nodeErrors.ErrNilCacher)
	require.Nil(t, body)
	gas, err := common.GetCacheHeaderGasData(nil, headerKey)
	require.ErrorIs(t, err, nodeErrors.ErrNilCacher)
	require.Nil(t, gas)
}

// A genuine valid native record is still available when its ordinary decoder
// dependency fails; no malformed bytes are needed to test error propagation.
func TestQualF2SP218OrdinaryNativeCachedDecodeAvailability(t *testing.T) {
	cacher, err := cache.NewLRUCache(8)
	require.NoError(t, err)
	codec := &marshal.GogoProtoMarshalizer{}
	key := []byte("ordinary-meta")
	expected := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 1}
	raw, err := codec.Marshal(expected)
	require.NoError(t, err)
	cacher.Put(key, raw, len(raw))
	detached := &block.ExecutionResult{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: key}}}

	noDecoder := errors.New("ordinary display decoder unavailable")
	decoder := &marshallerMock.MarshalizerStub{UnmarshalCalled: func(obj interface{}, buf []byte) error {
		require.IsType(t, &block.MiniBlock{}, obj)
		require.Equal(t, raw, buf)
		return noDecoder
	}}
	body, err := common.GetCachedBody(cacher, decoder, detached)
	require.ErrorIs(t, err, noDecoder)
	require.Nil(t, body)

	body, err = common.GetCachedBody(cacher, codec, nil)
	require.ErrorIs(t, err, common.ErrNilBaseExecutionResult)
	require.Nil(t, body)

	body, err = common.GetCachedBody(cacher, codec, detached)
	require.NoError(t, err)
	require.Equal(t, &block.Body{MiniBlocks: []*block.MiniBlock{expected}}, body)
}
