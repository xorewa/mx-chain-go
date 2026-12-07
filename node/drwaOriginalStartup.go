package node

import (
	"sync/atomic"
	"time"

	"github.com/multiversx/mx-chain-go/config"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
)

// The process can acquire its one original role once. The runner consumes it
// before entering the first managed component cycle.
var drwaOriginalProcessAcquired atomic.Bool

type acquiredDRWAOriginal struct {
	path  string
	store originalMount
	used  atomic.Bool
	// Set only by the actual acquired original native process owner.
	executedRelease func(*config.DRWAInitialProgrammeStartup) bool
	d16Transport    *d16qualification.Transport
}

type originalMount struct {
	device, inode, mount uint64
	readonly             bool
}

func (a *acquiredDRWAOriginal) consume() error {
	if a == nil || !a.used.CompareAndSwap(false, true) {
		return drwa.ErrDeploymentIdentity
	}
	return recheckOriginalStore(a)
}

// verifyExecutedRelease is a same-process original-generation observation.
// Persisted restart is independently checked but is not historical proof.
func (a *acquiredDRWAOriginal) verifyExecutedRelease(startup *config.DRWAInitialProgrammeStartup) bool {
	return a != nil && a.used.Load() && startup != nil && !startup.Persisted &&
		a.executedRelease != nil && a.executedRelease(startup)
}

// captureD16OriginalStore retains the actual successful acquisition read in
// the owning runner's public transport. It performs no acquisition or state read.
func (a *acquiredDRWAOriginal) captureD16OriginalStore(binding d16qualification.Binding, at time.Time, entries uint64) {
	a.d16Transport = d16qualification.NewTransportWithDiagnosticSample(d16qualification.OriginalStore(binding, at, entries),
		func() d16qualification.ObservationInstant { return time.Now() })
}
