//go:build linux

package processing

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/p2p"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/p2pmocks"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationCompleteStartupTransfersToNormalClose(t *testing.T) {
	holder := &managedProcessComponents{}
	holder.CompleteDRWAOriginalStartup()
	require.Error(t, holder.CheckSubcomponents())

	attempt := &drwaOriginalGenerationAttempt{chunkWorkers: make(map[drwaStartupChunkWorker]struct{})}
	abortStops, abortCloses, normalCloses := 0, 0, 0
	attempt.stopOnFailure(func() error {
		abortStops++
		return nil
	})
	attempt.closeOnFailure(func() error {
		abortCloses++
		return nil
	})
	messenger := newCaptureTestMessenger(nil)
	factory := &processComponentsFactory{drwaCaptureAttempt: attempt}
	processor := &p2pmocks.MessageProcessorStub{
		ProcessReceivedMessageCalled: func(_ p2p.MessageP2P, peer core.PeerID, _ p2p.MessageHandler) ([]byte, error) {
			return []byte(peer), nil
		},
	}
	require.NoError(t, factory.captureMessenger(messenger).RegisterMessageProcessor("trie", "original", processor))
	require.NoError(t, attempt.capture(func() error { return nil }, nil))
	holder.processComponents = &processComponents{
		drwaOriginalStartup:   attempt,
		drwaOriginalExecution: &attempt.work,
		executionManager: &processMocks.ExecutionManagerMock{CloseCalled: func() error {
			normalCloses++
			return nil
		}},
	}

	holder.CompleteDRWAOriginalStartup()

	require.Nil(t, holder.drwaOriginalStartup)
	require.Nil(t, holder.drwaOriginalExecution)
	require.Nil(t, attempt.registrations)
	require.Nil(t, attempt.stopOwners)
	require.Nil(t, attempt.closeOwners)
	require.Nil(t, attempt.chunkWorkers)
	key := [2]string{"trie", "original"}
	require.Contains(t, messenger.processors, key)
	ack, err := messenger.processors[key].ProcessReceivedMessage(nil, "still-live", nil)
	require.NoError(t, err)
	require.Equal(t, []byte("still-live"), ack)
	require.NoError(t, holder.Close())
	require.Equal(t, 1, normalCloses)
	require.Zero(t, abortStops)
	require.Zero(t, abortCloses)
	require.Contains(t, messenger.processors, key)
}

func TestDRWAOriginalGenerationFenceStartupRejectsCopiedDelivery(t *testing.T) {
	holder := &managedProcessComponents{}
	require.NoError(t, holder.FenceDRWAOriginalStartup())
	holder.processComponents = &processComponents{}
	require.NoError(t, holder.FenceDRWAOriginalStartup())

	for _, tc := range []struct {
		name      string
		detachErr error
	}{
		{name: "detached"},
		{name: "detach fails", detachErr: errors.New("unregister failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := &drwaOriginalGenerationAttempt{}
			holder.drwaOriginalStartup = attempt
			messenger := newCaptureTestMessenger(tc.detachErr)
			factory := &processComponentsFactory{drwaCaptureAttempt: attempt}
			backendCalls := 0
			backend := &p2pmocks.MessageProcessorStub{
				ProcessReceivedMessageCalled: func(p2p.MessageP2P, core.PeerID, p2p.MessageHandler) ([]byte, error) {
					backendCalls++
					return []byte("processed"), nil
				},
			}
			require.NoError(t, messenger.RegisterMessageProcessor("trie", "ordinary", backend))
			require.NoError(t, factory.captureMessenger(messenger).RegisterMessageProcessor("trie", "original", backend))
			key := [2]string{"trie", "original"}
			copied := messenger.processors[key]
			ack, err := copied.ProcessReceivedMessage(nil, "peer", nil)
			require.NoError(t, err)
			require.Equal(t, []byte("processed"), ack)

			require.True(t, attempt.work.Enter())
			defer attempt.work.Done()
			fenced := make(chan error, 1)
			go func() { fenced <- holder.FenceDRWAOriginalStartup() }()
			err = x20Await(t, fenced)
			if tc.detachErr == nil {
				require.NoError(t, err)
				require.NotContains(t, messenger.processors, key)
			} else {
				require.ErrorIs(t, err, tc.detachErr)
				require.Contains(t, messenger.processors, key)
			}

			ack, err = copied.ProcessReceivedMessage(nil, "peer", nil)
			require.Nil(t, ack)
			require.ErrorIs(t, err, p2p.ErrMessageShouldBeIgnored)
			require.Equal(t, 1, backendCalls)
			ack, err = messenger.processors[[2]string{"trie", "ordinary"}].ProcessReceivedMessage(nil, "peer", nil)
			require.NoError(t, err)
			require.Equal(t, []byte("processed"), ack)
			require.NoError(t, holder.FenceDRWAOriginalStartup(), "a second fence must not unregister twice")
		})
	}
}

func TestDRWAOriginalGenerationProcessCloseDrainsAttemptBeforeIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	original := openSyntheticOriginalOutput(t, path, 1, true)
	identityKey := []byte(drwa.DeploymentIdentityRecord)
	attempt := &drwaOriginalGenerationAttempt{}
	messenger := newCaptureTestMessenger(nil)
	factory := &processComponentsFactory{drwaCaptureAttempt: attempt}
	require.NoError(t, factory.captureMessenger(messenger).RegisterMessageProcessor("trie", "original", &p2pmocks.MessageProcessorStub{}))
	key := [2]string{"trie", "original"}
	copied := messenger.processors[key]

	released, release := x20Signal(t)
	workDone := make(chan struct{})
	require.True(t, attempt.work.Go(func() {
		<-released
		close(workDone)
	}))
	stopErr := errors.New("stop owner")
	closeErr := errors.New("close owner")
	var order []string
	attempt.stopOnFailure(func() error {
		order = append(order, "stop")
		release()
		return stopErr
	})
	attempt.closeOnFailure(func() error {
		order = append(order, "close")
		select {
		case <-workDone:
		default:
			t.Error("the owner closed before the attempt's admitted work finished")
		}
		identity, err := original.unit.db.Get(identityKey)
		require.NoError(t, err)
		require.Equal(t, original.identity.Raw(), identity)
		return closeErr
	})
	holder := &managedProcessComponents{processComponents: &processComponents{
		drwaOriginalStartup:   attempt,
		drwaOriginalExecution: &attempt.work,
		drwaNetworkIdentity:   original.unit,
	}}

	err := holder.Close()

	require.ErrorIs(t, err, stopErr)
	require.ErrorIs(t, err, closeErr)
	require.Equal(t, []string{"stop", "close"}, order)
	require.NotContains(t, messenger.processors, key)
	_, err = copied.ProcessReceivedMessage(nil, "peer", nil)
	require.ErrorIs(t, err, p2p.ErrMessageShouldBeIgnored)
	reopened := openSyntheticOriginalOutput(t, path, 1, false)
	identity, err := reopened.unit.db.Get(identityKey)
	require.NoError(t, err)
	require.Equal(t, original.identity.Raw(), identity)
}

func TestDRWAOriginalGenerationProcessCloseJoinsExecutionWithoutCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain")
	original := openSyntheticOriginalOutput(t, path, 1, true)
	identityKey := []byte(drwa.DeploymentIdentityRecord)
	work := &common.StartupWork{}
	released, release := x20Signal(t)
	readErr := make(chan error, 1)
	require.True(t, work.Go(func() {
		<-released
		_, err := original.unit.db.Get(identityKey)
		readErr <- err
	}))
	stopErr := errors.New("execution close")
	executionCloses := 0
	holder := &managedProcessComponents{processComponents: &processComponents{
		drwaNetworkIdentity:   original.unit,
		drwaOriginalExecution: work,
		executionManager: &processMocks.ExecutionManagerMock{CloseCalled: func() error {
			executionCloses++
			if work.Enter() {
				work.Done()
				t.Error("execution was still accepting work when its owner closed")
			}
			release()
			return stopErr
		}},
	}}

	require.ErrorIs(t, holder.Close(), stopErr)
	require.Equal(t, 1, executionCloses)
	require.NoError(t, x20Await(t, readErr), "admitted execution must keep access to the identity")
	reopened := openSyntheticOriginalOutput(t, path, 1, false)
	identity, err := reopened.unit.db.Get(identityKey)
	require.NoError(t, err)
	require.Equal(t, original.identity.Raw(), identity)
}
