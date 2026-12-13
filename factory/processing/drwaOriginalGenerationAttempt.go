package processing

import (
	"errors"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/p2p"
)

// ErrDRWAOriginalGenerationCapture identifies failure at the native capture
// boundary and preserves the error returned by the publisher.
var ErrDRWAOriginalGenerationCapture = errors.New("DRWA original-generation capture failed")

type drwaStartupChunkWorker interface {
	StopStartupChunks()
	WaitForStartupChunks()
}

type drwaOriginalGenerationAttempt struct {
	work            common.StartupWork
	captureComplete atomic.Bool
	registrations   []func() error
	stopOwners      []func() error
	closeOwners     []func() error
	retired         bool
	chunkWorkers    map[drwaStartupChunkWorker]struct{}
}

type drwaCaptureMessenger struct {
	p2p.Messenger
	attempt *drwaOriginalGenerationAttempt
}

func (messenger *drwaCaptureMessenger) RegisterMessageProcessor(topic, identifier string, processor p2p.MessageProcessor) error {
	if interceptor, ok := processor.(interface{ SetStartupWork(*common.StartupWork) }); ok {
		interceptor.SetStartupWork(&messenger.attempt.work)
	}
	if interceptor, ok := processor.(drwaStartupChunkWorker); ok {
		messenger.attempt.chunkWorkers[interceptor] = struct{}{}
	}
	err := messenger.Messenger.RegisterMessageProcessor(topic, identifier, &drwaCaptureProcessor{
		MessageProcessor: processor, work: &messenger.attempt.work,
	})
	if err != nil {
		return err
	}
	messenger.attempt.registrations = append(messenger.attempt.registrations, func() error {
		return messenger.Messenger.UnregisterMessageProcessor(topic, identifier)
	})
	return nil
}

type drwaCaptureProcessor struct {
	p2p.MessageProcessor
	work *common.StartupWork
}

func (processor *drwaCaptureProcessor) ProcessReceivedMessage(message p2p.MessageP2P, peer core.PeerID, handler p2p.MessageHandler) ([]byte, error) {
	if !processor.work.Enter() {
		return nil, p2p.ErrMessageShouldBeIgnored
	}
	defer processor.work.Done()
	return processor.MessageProcessor.ProcessReceivedMessage(message, peer, handler)
}

func (attempt *drwaOriginalGenerationAttempt) stopOnFailure(owners ...func() error) {
	if attempt != nil {
		attempt.stopOwners = append(attempt.stopOwners, owners...)
	}
}

func (attempt *drwaOriginalGenerationAttempt) closeOnFailure(owners ...func() error) {
	if attempt != nil {
		attempt.closeOwners = append(attempt.closeOwners, owners...)
	}
}

func (attempt *drwaOriginalGenerationAttempt) capture(record func() error, stop []func() error, closeOwners ...func() error) error {
	captureErr := record()
	if captureErr == nil {
		attempt.captureComplete.Store(true)
		return nil
	}

	attempt.stopOnFailure(stop...)
	attempt.closeOnFailure(closeOwners...)
	return attempt.retire(errors.Join(captureErr, ErrDRWAOriginalGenerationCapture))
}

func (attempt *drwaOriginalGenerationAttempt) fence() error {
	attempt.work.Fence()
	var result error
	for _, detach := range attempt.registrations {
		result = errors.Join(result, detach())
	}
	attempt.registrations = nil
	return result
}

func (attempt *drwaOriginalGenerationAttempt) retire(result error) error {
	if attempt.retired {
		return result
	}
	attempt.retired = true
	result = errors.Join(result, attempt.fence())
	for worker := range attempt.chunkWorkers {
		worker.StopStartupChunks()
	}
	for _, stopOwner := range attempt.stopOwners {
		result = errors.Join(result, stopOwner())
	}
	attempt.work.Wait()
	for worker := range attempt.chunkWorkers {
		worker.WaitForStartupChunks()
	}
	for _, closeOwner := range attempt.closeOwners {
		result = errors.Join(result, closeOwner())
	}
	return result
}

func (pcf *processComponentsFactory) drwaCaptureWork() *common.StartupWork {
	if pcf.drwaCaptureAttempt == nil {
		return nil
	}
	return &pcf.drwaCaptureAttempt.work
}

func (pcf *processComponentsFactory) captureMessenger(messenger p2p.Messenger) p2p.Messenger {
	if pcf.drwaCaptureAttempt == nil {
		return messenger
	}
	return &drwaCaptureMessenger{Messenger: messenger, attempt: pcf.drwaCaptureAttempt}
}
