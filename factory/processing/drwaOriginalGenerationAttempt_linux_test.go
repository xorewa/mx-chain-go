//go:build linux

package processing

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/requestHandlers"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/interceptors"
	"github.com/multiversx/mx-chain-go/process/interceptors/processor"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	retrieverMocks "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/stretchr/testify/require"
)

type captureTestMessenger struct {
	*p2pmocks.MessengerStub
	processors map[[2]string]p2p.MessageProcessor
	detached   chan struct{}
}

func newCaptureTestMessenger(detachError error) *captureTestMessenger {
	messenger := &captureTestMessenger{
		processors: make(map[[2]string]p2p.MessageProcessor),
		detached:   make(chan struct{}),
	}
	messenger.MessengerStub = &p2pmocks.MessengerStub{
		RegisterMessageProcessorCalled: func(topic, identifier string, processor p2p.MessageProcessor) error {
			messenger.processors[[2]string{topic, identifier}] = processor
			return nil
		},
		UnregisterMessageProcessorCalled: func(topic, identifier string) error {
			if detachError == nil {
				delete(messenger.processors, [2]string{topic, identifier})
			}
			close(messenger.detached)
			return detachError
		},
	}
	return messenger
}

func x20Await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("startup work did not finish")
		var zero T
		return zero
	}
}

func x20Signal(t *testing.T) (chan struct{}, func()) {
	t.Helper()
	ch := make(chan struct{})
	release := sync.OnceFunc(func() { close(ch) })
	t.Cleanup(release)
	return ch, release
}

func TestDRWAOriginalGenerationCaptureFailureRetiresEveryPublisherStage(t *testing.T) {
	const existing = "already published"
	stages := append(drwaOriginalOutputSteps(), existing)
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain")
			f := openSyntheticOriginalOutput(t, path, 1, true)
			if stage == existing {
				require.NoError(t, publishSyntheticOriginalOutput(f, nil))
			}
			attempt := &drwaOriginalGenerationAttempt{}
			register := func() (*captureTestMessenger, p2p.MessageProcessor) {
				messenger := newCaptureTestMessenger(nil)
				unrelated := &p2pmocks.MessageProcessorStub{}
				require.NoError(t, messenger.RegisterMessageProcessor("original", "unrelated", unrelated))
				pcf := &processComponentsFactory{drwaCaptureAttempt: attempt}
				wrapped := pcf.captureMessenger(messenger)
				require.NoError(t, wrapped.RegisterMessageProcessor("original", "owned", &p2pmocks.MessageProcessorStub{}))
				return messenger, messenger.processors[[2]string{"original", "owned"}]
			}
			main, mainCopied := register()
			archive, archiveCopied := register()
			workerReleased, releaseWorker := x20Signal(t)
			workerDone := make(chan struct{})
			require.True(t, attempt.work.Go(func() {
				defer close(workerDone)
				<-workerReleased
			}))
			cause := errors.New("capture stage failure")
			if stage == existing {
				cause = os.ErrExist
			}
			err := attempt.capture(func() error {
				return publishSyntheticOriginalOutput(f, func(current string) error {
					if current == stage {
						return cause
					}
					return nil
				})
			}, []func() error{func() error { releaseWorker(); return nil }}, func() error {
				select {
				case <-workerDone:
				default:
					t.Error("owner closed before its admitted worker finished")
				}
				require.False(t, f.unit.closed, "factory identity defer follows owner retirement")
				return nil
			})
			require.ErrorIs(t, err, cause)
			require.ErrorIs(t, err, ErrDRWAOriginalGenerationCapture)
			for _, messenger := range []*captureTestMessenger{main, archive} {
				require.Len(t, messenger.processors, 1)
				require.NotNil(t, messenger.processors[[2]string{"original", "unrelated"}])
			}
			for _, copied := range []p2p.MessageProcessor{mainCopied, archiveCopied} {
				_, lateErr := copied.ProcessReceivedMessage(nil, "", nil)
				require.ErrorIs(t, lateErr, p2p.ErrMessageShouldBeIgnored)
			}
			require.NoError(t, f.unit.Close())
			reopened := openSyntheticOriginalOutput(t, path, 1, false)
			switch stage {
			case existing, "set linked", "identity directory synced", "set verified":
				assertSyntheticOriginalOutput(t, reopened)
			default:
				requireNoSyntheticOutput(t, syntheticOriginalOutputPath(t, path))
				_, readErr := reopened.unit.readOriginalGenerationProvenance(reopened.expected, reopened.m, reopened.h)
				require.ErrorIs(t, readErr, errDRWAProvenanceMissing)
			}
		})
	}
}

func x20CaptureInterceptor(t *testing.T, multiple bool, create func([]byte) (process.InterceptedData, error), owner process.InterceptorProcessor) process.Interceptor {
	t.Helper()
	commonArgs := interceptors.ArgSingleDataInterceptor{
		Topic: "original", DataFactory: &mock.InterceptedDataFactoryStub{CreateCalled: create}, Processor: owner,
		Throttler:            &mock.InterceptorThrottlerStub{CanProcessCalled: func() bool { return true }},
		AntifloodHandler:     &mock.P2PAntifloodHandlerStub{},
		WhiteListRequest:     &testscommon.WhiteListHandlerStub{IsWhiteListedAtLeastOneCalled: func(_ [][]byte) bool { return true }},
		PreferredPeersHolder: &p2pmocks.PeersHolderStub{}, CurrentPeerId: "receiver",
		InterceptedDataVerifier: &mock.InterceptedDataVerifierMock{},
		ManagedPeersHolder:      &testscommon.ManagedPeersHolderStub{},
	}
	if !multiple {
		interceptor, err := interceptors.NewSingleDataInterceptor(commonArgs)
		require.NoError(t, err)
		return interceptor
	}
	interceptor, err := interceptors.NewMultiDataInterceptor(interceptors.ArgMultiDataInterceptor{
		Topic: commonArgs.Topic, DataFactory: commonArgs.DataFactory, Processor: commonArgs.Processor,
		Throttler: commonArgs.Throttler, AntifloodHandler: commonArgs.AntifloodHandler,
		WhiteListRequest: commonArgs.WhiteListRequest, PreferredPeersHolder: commonArgs.PreferredPeersHolder,
		CurrentPeerId: commonArgs.CurrentPeerId, InterceptedDataVerifier: commonArgs.InterceptedDataVerifier,
		ManagedPeersHolder: commonArgs.ManagedPeersHolder, Marshalizer: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
	})
	require.NoError(t, err)
	return interceptor
}

func x20CaptureBatch(t *testing.T, content *batch.Batch) *p2pmocks.P2PMessageMock {
	t.Helper()
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(content)
	require.NoError(t, err)
	return &p2pmocks.P2PMessageMock{DataField: raw, TopicField: "original", PeerField: "peer"}
}

func TestDRWAOriginalGenerationJoinsAdmittedIngressAndDetachedSave(t *testing.T) {
	for _, test := range []struct {
		name     string
		multiple bool
	}{{"single", false}, {"multi", true}} {
		t.Run(test.name, func(t *testing.T) {
			validateEntered, saveEntered, saveDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
			ingressEntered := make(chan struct{})
			syncReleased, releaseSync := x20Signal(t)
			saveReleased, releaseSave := x20Signal(t)
			cleaned := make(chan struct{})
			detachFault, captureFault := errors.New("detach failed"), errors.New("capture failed")
			attempt := &drwaOriginalGenerationAttempt{chunkWorkers: make(map[drwaStartupChunkWorker]struct{})}
			interceptor := x20CaptureInterceptor(t, test.multiple, func(data []byte) (process.InterceptedData, error) {
				if string(data) == "second" {
					close(ingressEntered)
					<-syncReleased
				}
				return &testscommon.InterceptedDataStub{IsForCurrentShardCalled: func() bool { return true }}, nil
			}, &mock.InterceptorProcessorStub{
				ValidateCalled: func(process.InterceptedData) error { close(validateEntered); return nil },
				SaveCalled: func(process.InterceptedData) (bool, error) {
					defer close(saveDone)
					close(saveEntered)
					<-saveReleased
					return true, nil
				},
			})
			deliver := func(value string) *p2pmocks.P2PMessageMock {
				if test.multiple {
					return x20CaptureBatch(t, &batch.Batch{Data: [][]byte{[]byte(value)}})
				}
				return &p2pmocks.P2PMessageMock{DataField: []byte(value), TopicField: "original", PeerField: "peer"}
			}
			main, archive := newCaptureTestMessenger(nil), newCaptureTestMessenger(detachFault)
			pcf := &processComponentsFactory{drwaCaptureAttempt: attempt}
			for _, messenger := range []*captureTestMessenger{main, archive} {
				require.NoError(t, pcf.captureMessenger(messenger).RegisterMessageProcessor("original", "owned", interceptor))
			}
			key := [2]string{"original", "owned"}
			mainCopied, archiveCopied := main.processors[key], archive.processors[key]
			_, err := mainCopied.ProcessReceivedMessage(deliver("first"), "peer", nil)
			require.NoError(t, err)
			x20Await(t, validateEntered)
			x20Await(t, saveEntered)
			secondMessage := deliver("second")
			ingressResult := make(chan error, 1)
			go func() {
				_, err := archiveCopied.ProcessReceivedMessage(secondMessage, "peer", nil)
				ingressResult <- err
			}()
			x20Await(t, ingressEntered)

			result := make(chan error, 1)
			secondary := errors.New("owner close failed")
			go func() {
				result <- attempt.capture(func() error { return captureFault }, nil, func() error {
					select {
					case <-saveDone:
					default:
						t.Error("owner closed before Validate/Save finished")
					}
					return secondary
				}, func() error { close(cleaned); return interceptor.Close() })
			}()
			x20Await(t, main.detached)
			x20Await(t, archive.detached)
			for _, copied := range []p2p.MessageProcessor{mainCopied, archiveCopied} {
				_, err = copied.ProcessReceivedMessage(nil, "", nil)
				require.ErrorIs(t, err, p2p.ErrMessageShouldBeIgnored)
			}
			releaseSync()
			require.ErrorIs(t, x20Await(t, ingressResult), p2p.ErrMessageShouldBeIgnored)
			select {
			case <-cleaned:
				t.Fatal("owner closed with an admitted Save blocked")
			default:
			}
			releaseSave()
			err = x20Await(t, result)
			require.ErrorIs(t, err, captureFault)
			require.ErrorIs(t, err, detachFault)
			require.ErrorIs(t, err, secondary)
			x20Await(t, cleaned)
			require.Empty(t, main.processors)
			require.Contains(t, archive.processors, key, "failed detach is fenced")
		})
	}
}

type captureBlockingCache struct {
	storage.Cacher
	blockedKey []byte
	entered    chan struct{}
	released   <-chan struct{}
	done       chan struct{}
}

func (cache *captureBlockingCache) Get(key []byte) (interface{}, bool) {
	if bytes.Equal(key, cache.blockedKey) {
		close(cache.entered)
		<-cache.released
		defer close(cache.done)
	}
	return cache.Cacher.Get(key)
}

func TestDRWAOriginalGenerationStopsAndJoinsTrieChunkAndRequester(t *testing.T) {
	attempt := &drwaOriginalGenerationAttempt{chunkWorkers: make(map[drwaStartupChunkWorker]struct{})}
	hasher := blake2b.NewBlake2b()
	holdChunk, releaseChunk := x20Signal(t)
	holdSend, releaseSend := x20Signal(t)
	realCache, err := cache.NewLRUCache(10)
	require.NoError(t, err)
	chunks := &captureBlockingCache{
		Cacher: realCache, blockedKey: hasher.Compute("second"), entered: make(chan struct{}),
		released: holdChunk, done: make(chan struct{}),
	}
	sendEntered, sendDone := make(chan struct{}), make(chan struct{})
	requester := &retrieverMocks.TrieNodeRequesterStub{RequestDataFromReferenceAndChunkCalled: func(_ []byte, _ uint32) error {
		defer close(sendDone)
		close(sendEntered)
		<-holdSend
		return nil
	}}
	sender, err := requestHandlers.NewResolverRequestHandler(&retrieverMocks.RequestersFinderStub{
		MetaChainRequesterCalled: func(string) (dataRetriever.Requester, error) { return requester, nil },
	}, cache.NewTimeCache(time.Second), &testscommon.WhiteListHandlerStub{}, 1, 0, time.Second, 0)
	require.NoError(t, err)
	sender.SetStartupWork(&attempt.work)
	chunkWorker, err := processor.NewTrieNodeChunksProcessor(processor.TrieNodesChunksProcessorArgs{
		Hasher: hasher, ChunksCacher: chunks, RequestInterval: 200 * time.Millisecond,
		RequestHandler: sender, Topic: "original", MaxAllowedChunks: 2, ChunkInactivityTimeout: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(chunkWorker.Stop)
	multi := x20CaptureInterceptor(t, true, func([]byte) (process.InterceptedData, error) {
		return nil, errors.New("a chunk must not reach the data factory")
	}, &mock.InterceptorProcessorStub{}).(*interceptors.MultiDataInterceptor)
	require.NoError(t, multi.SetChunkProcessor(chunkWorker))

	messenger := newCaptureTestMessenger(nil)
	pcf := &processComponentsFactory{drwaCaptureAttempt: attempt}
	require.NoError(t, pcf.captureMessenger(messenger).RegisterMessageProcessor("original", "owned", multi))
	copied := messenger.processors[[2]string{"original", "owned"}]
	message := func(ref []byte) *p2pmocks.P2PMessageMock {
		return x20CaptureBatch(t, &batch.Batch{Reference: ref, MaxChunks: 2, Data: [][]byte{[]byte("chunk")}})
	}
	_, err = copied.ProcessReceivedMessage(message(hasher.Compute("first")), core.PeerID("peer"), nil)
	require.NoError(t, err)
	x20Await(t, sendEntered)

	second := message(chunks.blockedKey)
	result := make(chan error, 1)
	go func() {
		_, err := copied.ProcessReceivedMessage(second, "peer", nil)
		result <- err
	}()
	x20Await(t, chunks.entered)
	captureResult := make(chan error, 1)
	captureFault := errors.New("capture failed while chunk request was in flight")
	go func() {
		captureResult <- attempt.capture(func() error { return captureFault }, nil, func() error {
			select {
			case <-sendDone:
			default:
				t.Error("requester closed prematurely")
			}
			select {
			case <-chunks.done:
			default:
				t.Error("chunk owner closed prematurely")
			}
			return multi.Close()
		})
	}()
	x20Await(t, messenger.detached)
	require.ErrorIs(t, x20Await(t, result), process.ErrProcessClosed)
	releaseSend()
	x20Await(t, sendDone)
	select {
	case <-captureResult:
		t.Fatal("capture failure returned with the chunk worker blocked")
	default:
	}
	releaseChunk()
	require.ErrorIs(t, x20Await(t, captureResult), captureFault)
	chunkWorker.WaitForStop()
	require.Empty(t, messenger.processors)
}
