//go:build !linux

package processing

import "github.com/multiversx/mx-chain-go/process/drwa"

// Publication needs the atomic no-replace directory rename and descriptor
// operations of the Linux implementation. Ordinary startup can still proceed.
type drwaOriginalOutputRoot struct{}

func pinDRWAOriginalOutput(string, drwaProvenanceDirectory) (*drwaOriginalOutputRoot, error) {
	return nil, nil
}

func (*drwaOriginalOutputRoot) publish([]byte, func(drwaProvenanceCaptureOpener) error, drwaOutputCheckpoint) error {
	return drwa.ErrDeploymentIdentity
}

func cleanInterruptedDRWAOutput(string, []byte, []byte) error { return nil }

func checkDRWAOutputDirectoryLock(*drwaIdentityDirectory) error { return nil }
