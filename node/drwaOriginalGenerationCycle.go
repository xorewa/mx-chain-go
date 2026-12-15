package node

import (
	"errors"
	"io"
)

type drwaOriginalStartupProcess interface {
	FenceDRWAOriginalStartup() error
	CompleteDRWAOriginalStartup()
}

type drwaOriginalGenerationCaptureSource interface {
	DRWAOriginalGenerationCapture() ([32]byte, uint32, error)
}

// closeDRWAOriginalGenerationCycle closes owners in dependency order
// and preserves close errors alongside the original startup failure.
func closeDRWAOriginalGenerationCycle(startupErr error, owners ...io.Closer) error {
	for _, owner := range owners {
		if owner != nil {
			startupErr = errors.Join(startupErr, owner.Close())
		}
	}
	return startupErr
}
