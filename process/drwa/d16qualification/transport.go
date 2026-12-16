package d16qualification

import (
	"sync"

	"github.com/multiversx/mx-chain-core-go/core/check"
	logger "github.com/multiversx/mx-chain-logger-go"
)

// Transport is owned by one original runner. Only its single acquisition
// observation can precede the configured CLI's existing file logger attachment.
// This is an output route, not proof that a file observer accepted the line.
type Transport struct {
	mu    sync.Mutex
	early string
	log   logger.Logger
	// Only the selected original runner installs this local qualification sink.
	// It reports the exact public message after the configured logger call.
	receipt    func(string) error
	receiptErr error
	// Immutable acquisition facts, retained even after the early payload is flushed.
	originalBinding Binding
	originalEmptyAt int64
	// The original runner owns this diagnostic-only sampler. It is not
	// available through a consensus or execution-time interface.
	diagnosticSample func() ObservationInstant
}

// SetReceiptSink binds a process-local receipt to the original runner before
// the configured file logger is attached. Ordinary transports leave it nil.
func (t *Transport) SetReceiptSink(sink func(string) error) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log == nil {
		t.receipt = sink
	}
}

// NewTransport retains the actual early observation as immutable public bytes,
// including its original observation time (not the later logger time).
func NewTransport(early Observation) *Transport {
	message, _ := message(early)
	t := &Transport{early: message}
	if early.Schema == Schema && early.Phase == "pre_genesis_original_store" &&
		early.OriginalEntries != nil && early.OriginalEntries.Availability == "observed" &&
		early.OriginalEntries.Count != nil && *early.OriginalEntries.Count == 0 &&
		early.OriginalEntries.Present != nil && !*early.OriginalEntries.Present {
		t.originalBinding = early.Binding
		t.originalEmptyAt = early.ObservedUnixMS
	}
	return t
}

// NewTransportWithDiagnosticSample binds the original runner's existing
// observation timestamp source once, at transport construction. The source
// is used only in the qualification output path, never in an execution gate.
func NewTransportWithDiagnosticSample(early Observation, sample func() ObservationInstant) *Transport {
	t := NewTransport(early)
	if t != nil {
		t.diagnosticSample = sample
	}
	return t
}

// CaptureDiagnostic passes an already sampled observation instant to the
// qualification writer. A transport without its original runner's sampler
// emits no such observation. There is no fallback clock.
func (t *Transport) CaptureDiagnostic(observe func(ObservationInstant)) {
	if t == nil || t.diagnosticSample == nil || observe == nil {
		return
	}
	at := t.diagnosticSample()
	if at != nil {
		observe(at)
	}
}

// OriginalStoreEmptyFor joins only this runner's actual original acquisition
// with its later account owner observation. This is scope evidence, never
// admission or authority to choose the original startup route.
func (t *Transport) OriginalStoreEmptyFor(binding Binding, at int64) bool {
	return t != nil && t.originalEmptyAt > 0 && t.originalEmptyAt <= at && t.originalBinding == binding
}

// Attach is called after the existing configured file logger attach and
// lifetime setup succeed. Attach is one-shot; it flushes before later output.
func (t *Transport) Attach(log logger.Logger) error {
	if t == nil || check.IfNil(log) {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log != nil {
		return t.receiptErr
	}
	t.log = log
	t.log.Info(t.early)
	if t.receipt != nil {
		if err := t.receipt(t.early); err != nil {
			t.receiptErr = err
			return err
		}
	}
	t.early = ""
	return nil
}

// Observe routes a later owner observation as a logger message with no args.
// Without the existing attachment there is no output or secondary buffer.
func (t *Transport) Observe(o Observation) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.log == nil {
		return
	}
	m, err := message(o)
	if err == nil {
		t.log.Info(m)
		if t.receipt != nil {
			_ = t.receipt(m) // the operator refuses an absent phase at aggregation
		}
	}
}
