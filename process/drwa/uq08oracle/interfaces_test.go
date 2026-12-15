package uq08oracle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundaryLatchExactWitnessAndOneShot(t *testing.T) {
	p := BoundaryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), EffectLegHash: h("8"), Phase: "source-executed", HeaderHash: h("4"),
		Role: "validator2", Boundary: "export", FailureMode: "process-stop"}
	w := BoundaryWitness{ManifestSHA256: p.ManifestSHA256, SelectionSHA256: p.SelectionSHA256,
		OperationHash: p.OperationHash, EffectLegHash: p.EffectLegHash, Phase: p.Phase, HeaderHash: p.HeaderHash,
		Role: p.Role, Boundary: p.Boundary, Canonical: true, Persisted: true}
	if err := (*BoundaryLatch)(nil).Fire(w, func(BoundaryPlan) error { return nil }); err == nil {
		t.Fatal("nil boundary latch accepted")
	}
	malformed := p
	malformed.SelectionSHA256 = "unselected"
	if err := (&BoundaryLatch{Plan: malformed}).Fire(w, func(BoundaryPlan) error { t.Fatal("malformed plan reached adapter"); return nil }); err == nil {
		t.Fatal("malformed boundary plan accepted")
	}
	if err := (&BoundaryLatch{Plan: p}).Fire(w, nil); err == nil {
		t.Fatal("missing fault adapter accepted")
	}
	for name, change := range map[string]func(*BoundaryWitness){
		"foreign operation":        func(w *BoundaryWitness) { w.OperationHash = h("9") },
		"foreign phase":            func(w *BoundaryWitness) { w.Phase = "complete" },
		"foreign header":           func(w *BoundaryWitness) { w.HeaderHash = h("9") },
		"foreign role":             func(w *BoundaryWitness) { w.Role = "observer1" },
		"unconfirmed canonicality": func(w *BoundaryWitness) { w.Canonical = false },
		"not persisted":            func(w *BoundaryWitness) { w.Persisted = false },
	} {
		t.Run(name, func(t *testing.T) {
			bad := w
			change(&bad)
			calls := 0
			latch := &BoundaryLatch{Plan: p}
			if err := latch.Fire(bad, func(BoundaryPlan) error { calls++; return nil }); err == nil || calls != 0 {
				t.Fatal("mismatched witness reached fault adapter")
			}
		})
	}
	latch := &BoundaryLatch{Plan: p}
	calls := 0
	if err := latch.Fire(w, func(got BoundaryPlan) error {
		calls++
		if got.FailureMode != "process-stop" || got.OperationHash != p.OperationHash {
			t.Fatal("fault selector changed before adapter")
		}
		return errors.New("injected stop failure")
	}); err == nil {
		t.Fatal("adapter error lost")
	}
	if err := latch.Fire(w, func(BoundaryPlan) error { calls++; return nil }); err == nil || calls != 1 {
		t.Fatal("second trigger reached adapter")
	}
}

func env(op string, raw string) Envelope {
	return envLeg(op, h("8"), raw)
}

func envLeg(op, leg, raw string) Envelope {
	b := []byte(raw)
	sum := sha256.Sum256(b)
	return Envelope{OperationHash: op, EffectLegHash: leg, SHA256: hex.EncodeToString(sum[:]), Bytes: b}
}

func TestDeliveryScheduleAuthenticatedOriginalOnly(t *testing.T) {
	p := DeliveryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), LegHashes: []string{h("8")}, Mode: "duplicate", Envelopes: []Envelope{env(h("3"), "native-envelope-a")}}
	verifyCalls := 0
	verify := func(e Envelope) error {
		verifyCalls++
		if !strings.HasPrefix(string(e.Bytes), "native-envelope-") {
			return errors.New("not an authenticated native envelope")
		}
		return nil
	}
	if _, err := PrepareDelivery(DeliveryPlan{}, verify); err == nil {
		t.Fatal("unselected delivery accepted")
	}
	if _, err := PrepareDelivery(p, nil); err == nil {
		t.Fatal("missing native verifier accepted")
	}
	unsupported := p
	unsupported.Mode = "resubmit"
	if _, err := PrepareDelivery(unsupported, verify); err == nil {
		t.Fatal("unsupported schedule accepted")
	}
	if _, err := (*DeliveryLatch)(nil).Prepare(verify); err == nil {
		t.Fatal("nil delivery latch accepted")
	}
	if _, err := (&DeliveryLatch{Plan: unsupported}).Prepare(verify); err == nil {
		t.Fatal("invalid schedule passed latch")
	}
	seq, err := PrepareDelivery(p, verify)
	if err != nil || len(seq) != 2 || string(seq[0]) != "native-envelope-a" || string(seq[1]) != "native-envelope-a" || verifyCalls != 1 {
		t.Fatalf("valid duplicate schedule refused: %v", err)
	}
	seq[0][0] = 'X'
	if string(seq[1]) != "native-envelope-a" || string(p.Envelopes[0].Bytes) != "native-envelope-a" {
		t.Fatal("schedule aliases source or duplicate envelope")
	}
	latch := &DeliveryLatch{Plan: p}
	if _, err := latch.Prepare(verify); err != nil {
		t.Fatal(err)
	}
	if _, err := latch.Prepare(verify); err == nil {
		t.Fatal("second schedule prepared")
	}
	bad := p
	bad.Envelopes = []Envelope{env(h("4"), "native-envelope-a")}
	if _, err := PrepareDelivery(bad, verify); err == nil {
		t.Fatal("foreign operation accepted")
	}
	bad = p
	bad.Envelopes = []Envelope{p.Envelopes[0]}
	bad.Envelopes[0].Bytes = []byte("forged")
	if _, err := PrepareDelivery(bad, verify); err == nil {
		t.Fatal("changed bytes accepted")
	}
	if _, err := PrepareDelivery(p, func(Envelope) error { return errors.New("native auth fail") }); err == nil {
		t.Fatal("native verifier refusal ignored")
	}
	p.Mode = "reorder"
	p.Envelopes = append(p.Envelopes, envLeg(h("3"), h("9"), "native-envelope-b"))
	p.LegHashes = append(p.LegHashes, h("9"))
	seq, err = PrepareDelivery(p, verify)
	if err != nil || string(seq[0]) != "native-envelope-b" || string(seq[1]) != "native-envelope-a" {
		t.Fatalf("valid reorder schedule refused: %v", err)
	}
	p.Envelopes[1] = p.Envelopes[0]
	if _, err := PrepareDelivery(p, verify); err == nil {
		t.Fatal("same envelope reordering accepted")
	}
}

type pauseFake struct {
	verifies, stops, resumes      int
	verifyErr, stopErr, resumeErr error
	verifyHook                    func()
}

func (f *pauseFake) VerifyOwnedRole(string, string) error {
	f.verifies++
	if f.verifyHook != nil {
		f.verifyHook()
	}
	return f.verifyErr
}
func (f *pauseFake) Stop() error   { f.stops++; return f.stopErr }
func (f *pauseFake) Resume() error { f.resumes++; return f.resumeErr }

func TestPauseDuringAlwaysResumesOwnedRole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f := &pauseFake{}
	if err := PauseDuring(nil, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.stops != 0 {
		t.Fatal("nil context reached stop")
	}
	if err := PauseDuring(ctx, "unselected", "validator2", f, func(context.Context) error { return nil }); err == nil || f.stops != 0 {
		t.Fatal("invalid manifest reached stop")
	}
	if err := PauseDuring(ctx, h("1"), "validator2", nil, func(context.Context) error { return nil }); err == nil {
		t.Fatal("nil adapter accepted")
	}
	if err := PauseDuring(ctx, h("1"), "validator2", f, nil); err == nil {
		t.Fatal("nil observer accepted")
	}
	if err := PauseDuring(ctx, h("1"), "validator2", f, func(context.Context) error { return errors.New("observation failed") }); err == nil || f.verifies != 1 || f.stops != 1 || f.resumes != 1 {
		t.Fatal("observation failure did not resume the exact role")
	}
	f = &pauseFake{resumeErr: errors.New("resume failed")}
	if err := PauseDuring(ctx, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.resumes != 1 {
		t.Fatal("resume failure hidden")
	}
	f = &pauseFake{verifyErr: errors.New("foreign PID")}
	if err := PauseDuring(ctx, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.stops != 0 {
		t.Fatal("unverified role stopped")
	}
	f = &pauseFake{stopErr: errors.New("stop partially failed")}
	if err := PauseDuring(ctx, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.resumes != 1 {
		t.Fatal("failed stop left a potentially paused role")
	}
	f = &pauseFake{}
	if err := PauseDuring(context.Background(), h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.stops != 0 {
		t.Fatal("unbounded pause started")
	}
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	f = &pauseFake{}
	if err := PauseDuring(expired, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.stops != 0 {
		t.Fatal("expired pause started")
	}
	between, cancelBetween := context.WithTimeout(context.Background(), time.Second)
	f = &pauseFake{verifyHook: cancelBetween}
	if err := PauseDuring(between, h("1"), "validator2", f, func(context.Context) error { return nil }); err == nil || f.verifies != 1 || f.stops != 0 {
		t.Fatal("deadline expiry during role verification reached stop")
	}
}

func TestBoundaryLatchConcurrentOneShot(t *testing.T) {
	p := BoundaryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), EffectLegHash: h("8"), Phase: "source-executed", HeaderHash: h("4"),
		Role: "validator2", Boundary: "export", FailureMode: "process-stop"}
	w := BoundaryWitness{ManifestSHA256: p.ManifestSHA256, SelectionSHA256: p.SelectionSHA256,
		OperationHash: p.OperationHash, EffectLegHash: p.EffectLegHash, Phase: p.Phase, HeaderHash: p.HeaderHash,
		Role: p.Role, Boundary: p.Boundary, Canonical: true, Persisted: true}
	latch := &BoundaryLatch{Plan: p}
	var calls atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = latch.Fire(w, func(BoundaryPlan) error { calls.Add(1); return nil })
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("fault adapter called %d times", calls.Load())
	}
}

func TestDeliveryLatchConcurrentOneShot(t *testing.T) {
	p := DeliveryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), LegHashes: []string{h("8")}, Mode: "duplicate", Envelopes: []Envelope{env(h("3"), "native-envelope-a")}}
	latch := &DeliveryLatch{Plan: p}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := latch.Prepare(func(Envelope) error { return nil }); err == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("schedules prepared %d times", accepted.Load())
	}
}

func BenchmarkBoundaryLatchExactComponent(b *testing.B) {
	p := BoundaryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), EffectLegHash: h("8"), Phase: "source-executed", HeaderHash: h("4"),
		Role: "validator2", Boundary: "export", FailureMode: "process-stop"}
	w := BoundaryWitness{ManifestSHA256: p.ManifestSHA256, SelectionSHA256: p.SelectionSHA256,
		OperationHash: p.OperationHash, EffectLegHash: p.EffectLegHash, Phase: p.Phase, HeaderHash: p.HeaderHash,
		Role: p.Role, Boundary: p.Boundary, Canonical: true, Persisted: true}
	adapter := func(BoundaryPlan) error { return nil }
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		latch := BoundaryLatch{Plan: p}
		if err := latch.Fire(w, adapter); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDeliveryScheduleExactComponent(b *testing.B) {
	p := DeliveryPlan{ManifestSHA256: h("1"), SelectionSHA256: h("2"),
		OperationHash: h("3"), LegHashes: []string{h("8")}, Mode: "duplicate", Envelopes: []Envelope{env(h("3"), "native-envelope-a")}}
	verify := func(Envelope) error { return nil }
	b.ReportAllocs()
	b.SetBytes(int64(len(p.Envelopes[0].Bytes)))
	for i := 0; i < b.N; i++ {
		if _, err := PrepareDelivery(p, verify); err != nil {
			b.Fatal(err)
		}
	}
}
