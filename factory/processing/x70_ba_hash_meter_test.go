package processing

import (
	"runtime"
	"strings"
	"sync"

	"github.com/multiversx/mx-chain-core-go/hashing"
)

// Forwarding factory hasher, confined to test observation. Native and other
// calls are counted separately on the same instance installed in the owners.
type x70BAHashMeter struct {
	hashing.Hasher
	mu                   sync.Mutex
	calls, bytes, native int
}

func (m *x70BAHashMeter) Compute(s string) []byte {
	var pcs [48]uintptr
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs[:])])
	native := false
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, "/process/drwa.") {
			native = true
			break
		}
		if !more {
			break
		}
	}
	m.mu.Lock()
	m.calls++
	m.bytes += len(s)
	if native {
		m.native++
	}
	m.mu.Unlock()
	return m.Hasher.Compute(s)
}

func (m *x70BAHashMeter) EmptyHash() []byte { return m.Compute("") }

func (m *x70BAHashMeter) reset() { m.mu.Lock(); m.calls, m.bytes, m.native = 0, 0, 0; m.mu.Unlock() }
func (m *x70BAHashMeter) snapshot() (int, int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls, m.bytes, m.native
}
