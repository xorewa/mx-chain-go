package processor_test

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationFencesInterceptorNotifications(t *testing.T) {
	t.Run("header", func(t *testing.T) {
		header := &block.Header{Nonce: 8}
		hash := []byte("header")
		intercepted := &struct {
			testscommon.InterceptedDataStub
			mock.GetHdrHandlerStub
		}{
			InterceptedDataStub: testscommon.InterceptedDataStub{HashCalled: func() []byte { return hash }},
			GetHdrHandlerStub:   mock.GetHdrHandlerStub{HeaderHandlerCalled: func() data.HeaderHandler { return header }},
		}
		args := createMockHdrArgument()
		stored := 0
		args.Headers = &mock.HeadersCacherStub{AddCalled: func(h []byte, value data.HeaderHandler) {
			require.Equal(t, hash, h)
			require.Same(t, header, value)
			stored++
		}}
		interceptor, err := processor.NewHdrInterceptorProcessor(args)
		require.NoError(t, err)
		assertX20FencedNotifications(t, interceptor, intercepted, hash, header)
		require.Equal(t, 2, stored, "an admitted synchronous Save completes its pool insertion")
	})
	t.Run("miniblock", func(t *testing.T) {
		intercepted := createInteceptedMiniblock(&block.MiniBlock{SenderShardID: 1})
		args := createMockMiniblockArgument()
		args.WhiteListHandler = &testscommon.WhiteListHandlerStub{IsWhiteListedCalled: func(process.InterceptedData) bool { return true }}
		stored := 0
		args.MiniblockCache = &cache.CacherStub{HasOrAddCalled: func(h []byte, value interface{}, _ int) (bool, bool) {
			require.Equal(t, intercepted.Hash(), h)
			require.Same(t, intercepted.Miniblock(), value)
			stored++
			return false, true
		}}
		interceptor, err := processor.NewMiniblockInterceptorProcessor(args)
		require.NoError(t, err)
		assertX20FencedNotifications(t, interceptor, intercepted, intercepted.Hash(), intercepted.Miniblock())
		require.Equal(t, 2, stored)
	})
}

func assertX20FencedNotifications(t *testing.T, interceptor interface {
	process.InterceptorProcessor
	SetStartupWork(*common.StartupWork)
}, input process.InterceptedData, expectedHash []byte, expectedValue interface{}) {
	t.Helper()
	const topic = "original test topic"
	type notification struct {
		topic string
		hash  []byte
		value interface{}
	}
	var work common.StartupWork
	interceptor.SetStartupWork(&work)
	calls := make(chan notification, 2)
	interceptor.RegisterHandler(func(gotTopic string, gotHash []byte, gotValue interface{}) {
		calls <- notification{gotTopic, gotHash, gotValue}
	})
	added, err := interceptor.Save(input, "", topic, "")
	require.NoError(t, err)
	require.True(t, added)
	work.Fence()
	work.Wait()
	select {
	case actual := <-calls:
		require.Equal(t, notification{topic, expectedHash, expectedValue}, actual)
	default:
		t.Fatal("joined notification was not delivered")
	}
	added, err = interceptor.Save(input, "", topic, "")
	require.NoError(t, err)
	require.True(t, added)
	select {
	case unexpected := <-calls:
		t.Fatalf("fenced notification was delivered: %v", unexpected.topic)
	case <-time.After(20 * time.Millisecond):
	}
}
