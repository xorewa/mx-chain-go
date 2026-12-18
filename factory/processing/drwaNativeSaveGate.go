package processing

import (
	"fmt"
	"sync"

	"github.com/multiversx/mx-chain-go/vm"
)

// errNativeSavesClosing refuses block work that starts after the DRWA owner
// began closing. The refused block is neither executed nor committed, so no
// native write can follow a capture that the closing history must refuse.
var errNativeSavesClosing = fmt.Errorf("%w: DRWA native history is closing", vm.ErrDRWAExecution)

// nativeSaveGate counts admitted block processing and commits, whose native
// saves are captured by the certificate window, until the owner closes.
type nativeSaveGate struct {
	mu      sync.Mutex
	active  int
	closing bool
	idle    chan struct{}
}

// EnterNativeSave admits block work before its first native save. The
// release is idempotent. A closing owner refuses new work.
func (e *drwaFinalityEvidence) EnterNativeSave() (func(), error) {
	g := &e.saveGate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return nil, errNativeSavesClosing
	}
	g.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.active--
			if g.active == 0 && g.idle != nil {
				close(g.idle)
				g.idle = nil
			}
		})
	}, nil
}

// closeNativeSaves refuses new block work and returns a channel that is
// closed once every admitted block has finished its native saves. The
// component lifecycle owner bounds the wait; DRWA code reads no clock.
func (e *drwaFinalityEvidence) closeNativeSaves() <-chan struct{} {
	g := &e.saveGate
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	if g.active == 0 {
		idle := make(chan struct{})
		close(idle)
		return idle
	}
	if g.idle == nil {
		g.idle = make(chan struct{})
	}
	return g.idle
}

// drwaNativeSaveCloser is the process-component view of the gate.
type drwaNativeSaveCloser interface {
	closeNativeSaves() <-chan struct{}
}

// drwaNativeSaveCloser returns the installed window owner, or nil.
func (pcf *processComponentsFactory) drwaNativeSaveCloser() drwaNativeSaveCloser {
	if pcf.drwaNativeSaves == nil {
		return nil
	}
	return pcf.drwaNativeSaves
}
