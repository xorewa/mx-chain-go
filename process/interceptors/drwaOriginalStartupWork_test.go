package interceptors_test

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	"github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/stretchr/testify/require"
)

type startupAwareProcessor struct {
	*mock.InterceptorProcessorStub
	work *common.StartupWork
}

func (p *startupAwareProcessor) SetStartupWork(work *common.StartupWork) { p.work = work }

func TestDRWAOriginalGenerationInterceptorsRefuseSaveAfterFence(t *testing.T) {
	for _, name := range []string{"single", "multi"} {
		t.Run(name, func(t *testing.T) {
			var work, second common.StartupWork
			owner := &startupAwareProcessor{InterceptorProcessorStub: &mock.InterceptorProcessorStub{
				ValidateCalled: func(process.InterceptedData) error {
					t.Error("fenced data reached validation")
					return nil
				},
				SaveCalled: func(process.InterceptedData) (bool, error) {
					t.Error("fenced data reached storage")
					return false, nil
				},
			}}
			data := &mock.InterceptedDataFactoryStub{
				CreateCalled: func([]byte) (process.InterceptedData, error) {
					return &testscommon.InterceptedDataStub{
						IsForCurrentShardCalled: func() bool { return true },
						HashCalled:              func() []byte { return []byte("hash") },
					}, nil
				},
			}
			throttler := createMockThrottler()
			var intercept interface {
				p2p.MessageProcessor
				SetStartupWork(*common.StartupWork)
			}
			payload := []byte("native input")
			if name == "multi" {
				arg := createMockArgMultiDataInterceptor()
				arg.Marshalizer = &marshal.GogoProtoMarshalizer{}
				arg.Processor, arg.DataFactory, arg.Throttler = owner, data, throttler
				multi, err := interceptors.NewMultiDataInterceptor(arg)
				require.NoError(t, err)
				intercept = multi
				payload, err = arg.Marshalizer.Marshal(&batch.Batch{Data: [][]byte{payload}})
				require.NoError(t, err)
			} else {
				arg := createMockArgSingleDataInterceptor()
				arg.Processor, arg.DataFactory, arg.Throttler = owner, data, throttler
				single, err := interceptors.NewSingleDataInterceptor(arg)
				require.NoError(t, err)
				intercept = single
			}

			intercept.SetStartupWork(&work)
			intercept.SetStartupWork(&second)
			require.Same(t, &work, owner.work)
			work.Fence()
			defer func() {
				second.Fence()
				second.Wait()
				work.Wait()
			}()
			message := &p2pmocks.P2PMessageMock{DataField: payload, TopicField: "test topic", PeerField: "peer"}
			id, err := intercept.ProcessReceivedMessage(message, "peer", nil)
			require.ErrorIs(t, err, p2p.ErrMessageShouldBeIgnored)
			require.Equal(t, []byte("hash"), id)
			require.EqualValues(t, 1, throttler.StartProcessingCount())
			require.EqualValues(t, 1, throttler.EndProcessingCount())
		})
	}
}

func TestDRWAOriginalGenerationInterceptorStopsAndJoinsNativeChunkWorker(t *testing.T) {
	arg := createMockArgMultiDataInterceptor()
	arg.Marshalizer = &marshal.GogoProtoMarshalizer{}
	arg.WhiteListRequest = &testscommon.WhiteListHandlerStub{IsWhiteListedAtLeastOneCalled: func(_ [][]byte) bool { return true }}
	multi, err := interceptors.NewMultiDataInterceptor(arg)
	require.NoError(t, err)
	chunks, err := cache.NewLRUCache(4)
	require.NoError(t, err)
	hasher := blake2b.NewBlake2b()
	worker, err := processor.NewTrieNodeChunksProcessor(processor.TrieNodesChunksProcessorArgs{
		Hasher: hasher, ChunksCacher: chunks, RequestInterval: time.Second, Topic: arg.Topic,
		RequestHandler: &testscommon.RequestHandlerStub{}, MaxAllowedChunks: 2, ChunkInactivityTimeout: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		worker.Stop()
		worker.WaitForStop()
		require.NoError(t, multi.Close())
	})
	require.NoError(t, multi.SetChunkProcessor(worker))

	payload, err := arg.Marshalizer.Marshal(&batch.Batch{
		Reference: hasher.Compute("two chunks"), MaxChunks: 2, Data: [][]byte{[]byte("first chunk")},
	})
	require.NoError(t, err)
	message := &p2pmocks.P2PMessageMock{DataField: payload, TopicField: arg.Topic, PeerField: "peer"}
	id, err := multi.ProcessReceivedMessage(message, "peer", nil)
	require.NoError(t, err)
	require.Nil(t, id, "the incomplete batch must stay with the chunk worker")
	require.Equal(t, 1, chunks.Len())

	multi.StopStartupChunks()
	multi.WaitForStartupChunks()
	id, err = multi.ProcessReceivedMessage(message, "peer", nil)
	require.ErrorIs(t, err, process.ErrProcessClosed)
	require.Nil(t, id)
}
