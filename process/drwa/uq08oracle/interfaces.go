package uq08oracle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// BoundaryPlan is the P2-A test-only latch selection. The caller must obtain
// the witness from the exact native operation and header readers; a timer is
// never a boundary witness. It carries no permission to stop a process.
type BoundaryPlan struct {
	ManifestSHA256  string `json:"manifest_sha256"`
	SelectionSHA256 string `json:"selection_sha256"`
	OperationHash   string `json:"operation_hash"`
	EffectLegHash   string `json:"effect_leg_hash"`
	Phase           string `json:"phase"`
	HeaderHash      string `json:"header_hash"`
	Role            string `json:"role"`
	Boundary        string `json:"boundary"`
	FailureMode     string `json:"failure_mode"`
}

type BoundaryWitness struct {
	ManifestSHA256  string `json:"manifest_sha256"`
	SelectionSHA256 string `json:"selection_sha256"`
	OperationHash   string `json:"operation_hash"`
	EffectLegHash   string `json:"effect_leg_hash"`
	Phase           string `json:"phase"`
	HeaderHash      string `json:"header_hash"`
	Role            string `json:"role"`
	Boundary        string `json:"boundary"`
	Canonical       bool   `json:"canonical"`
	Persisted       bool   `json:"persisted"`
}

var failureModes = map[string]bool{
	"process-stop": true, "deterministic-application-error": true,
	"failed-write": true, "failed-revert": true,
	"interrupted-persistence": true, "failed-restoration": true,
}

// BoundaryLatch admits one invocation of the supplied, separately admitted
// process/test-fault adapter. It refuses mismatch before the adapter is called.
type BoundaryLatch struct {
	Plan  BoundaryPlan
	mu    sync.Mutex
	fired bool
}

func (l *BoundaryLatch) Fire(w BoundaryWitness, adapter func(BoundaryPlan) error) error {
	if l == nil {
		return errors.New("boundary latch absent")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fired {
		return errors.New("boundary latch already used or absent")
	}
	p := l.Plan
	if !hex64.MatchString(p.ManifestSHA256) || !hex64.MatchString(p.SelectionSHA256) ||
		!hex64.MatchString(p.OperationHash) || !hex64.MatchString(p.EffectLegHash) ||
		!hex64.MatchString(p.HeaderHash) ||
		p.Phase == "" || p.Role == "" || !boundaries[p.Boundary] || !failureModes[p.FailureMode] {
		return errors.New("boundary plan unselected or malformed")
	}
	if w.ManifestSHA256 != p.ManifestSHA256 || w.SelectionSHA256 != p.SelectionSHA256 ||
		w.OperationHash != p.OperationHash || w.EffectLegHash != p.EffectLegHash || w.Phase != p.Phase ||
		w.HeaderHash != p.HeaderHash || w.Role != p.Role ||
		w.Boundary != p.Boundary || !w.Canonical || !w.Persisted {
		return errors.New("boundary witness differs from exact selected operation")
	}
	if adapter == nil {
		return errors.New("admitted fault adapter absent")
	}
	l.fired = true // even a failed adapter cannot silently fire twice
	return adapter(p)
}

// Envelope is a native transport message already produced by the selected
// operation. VerifyEnvelope must authenticate it against the native wire and
// operation identity before a duplicate/reorder schedule is returned.
type Envelope struct {
	OperationHash string `json:"operation_hash"`
	EffectLegHash string `json:"effect_leg_hash"`
	SHA256        string `json:"sha256"`
	Bytes         []byte `json:"bytes"`
}

type DeliveryPlan struct {
	ManifestSHA256  string     `json:"manifest_sha256"`
	SelectionSHA256 string     `json:"selection_sha256"`
	OperationHash   string     `json:"operation_hash"`
	LegHashes       []string   `json:"leg_hashes"`
	Mode            string     `json:"mode"`
	Envelopes       []Envelope `json:"envelopes"`
}

// PrepareDelivery validates every original envelope before returning a
// proposed schedule. It never submits a transaction or fabricates an ACK.
// A native transport adapter, supported mode and admission remain separate.
func PrepareDelivery(p DeliveryPlan, verifyEnvelope func(Envelope) error) ([][]byte, error) {
	if !hex64.MatchString(p.ManifestSHA256) || !hex64.MatchString(p.SelectionSHA256) ||
		!hex64.MatchString(p.OperationHash) ||
		verifyEnvelope == nil {
		return nil, errors.New("delivery plan or native envelope verifier missing")
	}
	if (p.Mode == "duplicate" && len(p.Envelopes) != 1) ||
		(p.Mode == "reorder" && len(p.Envelopes) != 2) ||
		(p.Mode != "duplicate" && p.Mode != "reorder") || len(p.LegHashes) != len(p.Envelopes) {
		return nil, errors.New("unsupported delivery schedule")
	}
	for i, envelope := range p.Envelopes {
		if envelope.OperationHash != p.OperationHash || !hex64.MatchString(p.LegHashes[i]) ||
			envelope.EffectLegHash != p.LegHashes[i] ||
			len(envelope.Bytes) == 0 ||
			!hex64.MatchString(envelope.SHA256) {
			return nil, errors.New("foreign or empty native envelope")
		}
		sum := sha256.Sum256(envelope.Bytes)
		if hex.EncodeToString(sum[:]) != envelope.SHA256 {
			return nil, errors.New("native envelope bytes differ from seal")
		}
		if err := verifyEnvelope(envelope); err != nil {
			return nil, fmt.Errorf("native envelope authentication refused: %w", err)
		}
	}
	if p.Mode == "duplicate" {
		return [][]byte{bytes.Clone(p.Envelopes[0].Bytes), bytes.Clone(p.Envelopes[0].Bytes)}, nil
	}
	if bytes.Equal(p.Envelopes[0].Bytes, p.Envelopes[1].Bytes) ||
		p.Envelopes[0].SHA256 == p.Envelopes[1].SHA256 ||
		p.LegHashes[0] == p.LegHashes[1] {
		return nil, errors.New("reorder requires two distinct native envelopes")
	}
	return [][]byte{bytes.Clone(p.Envelopes[1].Bytes), bytes.Clone(p.Envelopes[0].Bytes)}, nil
}

// DeliveryLatch permits a prepared schedule exactly once. The admitted native
// adapter must also prove that its actual delivery consumes this one schedule.
type DeliveryLatch struct {
	Plan     DeliveryPlan
	mu       sync.Mutex
	prepared bool
}

func (l *DeliveryLatch) Prepare(verifyEnvelope func(Envelope) error) ([][]byte, error) {
	if l == nil {
		return nil, errors.New("delivery schedule absent")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.prepared {
		return nil, errors.New("delivery schedule already prepared or absent")
	}
	sequence, err := PrepareDelivery(l.Plan, verifyEnvelope)
	if err != nil {
		return nil, err
	}
	l.prepared = true
	return sequence, nil
}

// PauseAdapter can only be supplied by the reviewed package operator. It must
// verify the exact package-owned PID/start ticks/argv before Stop and Resume.
type PauseAdapter interface {
	VerifyOwnedRole(manifestSHA256, role string) error
	Stop() error
	Resume() error
}

// PauseDuring is the P4-A process-interruption interface. A measured deadline
// is mandatory, and Resume is attempted even if observation fails. No concrete
// process implementation is installed in the node by this package.
func PauseDuring(ctx context.Context, manifestSHA256, role string, adapter PauseAdapter,
	observe func(context.Context) error) (err error) {
	if ctx == nil || adapter == nil || observe == nil || !hex64.MatchString(manifestSHA256) || role == "" {
		return errors.New("pause selection or adapter missing")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("measured pause deadline missing")
	}
	if ctx.Err() != nil {
		return fmt.Errorf("pause deadline already expired: %w", ctx.Err())
	}
	if err := adapter.VerifyOwnedRole(manifestSHA256, role); err != nil {
		return fmt.Errorf("package-owned role not verified: %w", err)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("pause deadline expired before stop: %w", ctx.Err())
	}
	defer func() {
		if resumeErr := adapter.Resume(); resumeErr != nil {
			err = errors.Join(err, fmt.Errorf("process resume failed: %w", resumeErr))
		}
	}()
	if err := adapter.Stop(); err != nil {
		return fmt.Errorf("process stop refused: %w", err)
	}
	return observe(ctx)
}
