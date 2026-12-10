package drwa

import (
	"bytes"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The other rows' synthetic family owner remains the verifier. This wrapper
// only pauses its first invocation inside the real creation boundary.
type r41CreateGate struct {
	owner   *sp223Owner
	entered chan struct{}
	release chan struct{}
	first   atomic.Bool
	mu      sync.Mutex
}

func (g *r41CreateGate) IsInterfaceNil() bool { return g == nil }
func (g *r41CreateGate) VerifyTransition(b ConvergenceBinding) error {
	if g.first.CompareAndSwap(false, true) {
		close(g.entered)
		<-g.release
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.owner.VerifyTransition(b)
}

func r41CreateResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("creation did not return")
		return nil
	}
}

// Both contenders enter the real records owner. The first is paused before
// any write, so the other must be refused without advancing the journal.
func r41OverlapCreate(t *testing.T, w *sp223World, first, second convergenceTransition) {
	t.Helper()
	gate := &r41CreateGate{owner: w.owner, entered: make(chan struct{}), release: make(chan struct{})}
	for family := range w.host.args.Owners {
		w.host.args.Owners[family] = gate
	}
	var workers sync.WaitGroup
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	defer func() { release(); workers.Wait() }()
	start := func(tr convergenceTransition) <-chan error {
		result := make(chan error, 1)
		workers.Add(1)
		go func() {
			defer workers.Done()
			result <- w.records.create(tr)
		}()
		return result
	}
	root, journal, budget := w.root(), w.store.JournalLen(), w.value(sp223BudgetKey)
	firstResult := start(first)
	select {
	case <-gate.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("first creation did not enter the family owner")
	}
	require.ErrorIs(t, r41CreateResult(t, start(second)), ErrExecutionBusy)
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
	require.Equal(t, budget, w.value(sp223BudgetKey))
	release()
	require.NoError(t, r41CreateResult(t, firstResult))
	workers.Wait()
	for family := range w.host.args.Owners {
		w.host.args.Owners[family] = w.owner
	}
}

// r41CreateCharge counts the two retained items of each phase (receipt and
// progress) plus the single-use predecessor entitlement where required.
func r41CreateCharge(t *testing.T, w *sp223World, binding []byte) uint64 {
	t.Helper()
	decoded, err := w.host.decode(binding)
	require.NoError(t, err)
	family, ok := convergenceFamilies[string(decoded.Family)]
	require.True(t, ok)
	if family.entitlement {
		return 3
	}
	return 2
}

// Prove the same creation contract for any two owner-admitted inputs, with
// one canonical receipt per identity and a byte-stable replay after reopen.
func r41AssertConcurrentCreation(t *testing.T, w *sp223World, first, second convergenceTransition) []byte {
	t.Helper()
	keyA, bindingA, err := w.records.encode(first)
	require.NoError(t, err)
	keyB, bindingB, err := w.records.encode(second)
	require.NoError(t, err)
	duplicate := bytes.Equal(keyA, keyB)
	if duplicate {
		require.Equal(t, bindingA, bindingB)
	} else {
		require.NotEqual(t, bindingA, bindingB)
	}

	before := w.value(sp223BudgetKey)
	r41OverlapCreate(t, w, first, second)
	afterFirst := w.value(sp223BudgetKey)
	require.Equal(t, binary.BigEndian.Uint64(before)+r41CreateCharge(t, w, bindingA), binary.BigEndian.Uint64(afterFirst))
	// A serialized retry creates the distinct transition, or is an exact
	// replay of the already allocated canonical identity.
	require.NoError(t, w.records.create(second))
	afterBoth := w.value(sp223BudgetKey)
	if duplicate {
		require.Equal(t, afterFirst, afterBoth)
	} else {
		require.Equal(t, binary.BigEndian.Uint64(afterFirst)+r41CreateCharge(t, w, bindingB), binary.BigEndian.Uint64(afterBoth))
	}

	for _, tr := range []convergenceTransition{first, second} {
		key, binding, err := w.records.encode(tr)
		require.NoError(t, err)
		got, progress, err := w.records.observe(tr)
		require.NoError(t, err)
		require.Equal(t, binding, got)
		require.Equal(t, "PENDING", progress.status)
		require.Equal(t, []byte{0}, progress.bitmap)
		require.Len(t, progress.acks, len(tr.shards))
		for _, ack := range progress.acks {
			require.Empty(t, ack)
		}
		identity := bytes.TrimPrefix(key, []byte("ELRONDDRWA@convergence@"))
		receipt := convergenceReceiptPrefix + string(w.hasher.Compute(string(identity)))
		require.Equal(t, w.hasher.Compute(string(binding)), w.value(receipt))
	}

	w.restart()
	root, journal := w.root(), w.store.JournalLen()
	// Competing owner-authenticated proposals still cannot replace an
	// immutable retained identity. The synthetic family owner authenticates
	// the proposed binding; the real retained-record check decides.
	conflicting := first
	conflicting.target = bytes.Repeat([]byte{99}, len(first.target))
	conflictKey, conflictBinding, err := w.records.encode(conflicting)
	require.NoError(t, err)
	require.Equal(t, keyA, conflictKey)
	require.NotEqual(t, bindingA, conflictBinding)
	w.admit(conflicting)
	require.NoError(t, w.host.VerifyTransition(conflictBinding), "family verifier accepts the proposed binding")
	retained := w.value(string(keyA))
	require.NotEmpty(t, retained)
	require.ErrorIs(t, w.records.create(conflicting), errConvergence, "retained identity refuses another target even after verification")
	require.Equal(t, retained, w.value(string(keyA)), "refusal preserves the original retained bytes")
	require.Equal(t, afterBoth, w.value(sp223BudgetKey))
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
	for _, tr := range []convergenceTransition{first, second, second, first} {
		require.NoError(t, w.records.create(tr))
	}
	require.Equal(t, afterBoth, w.value(sp223BudgetKey))
	require.Equal(t, root, w.root())
	require.Equal(t, journal, w.store.JournalLen())
	return bytes.Clone(root)
}

func TestQualR41SP223ConcurrentTransitionCreation(t *testing.T) {
	for _, name := range []string{"same-instance", "same-subject-family", "same-subject-cross-family", "different-subjects-same-family"} {
		t.Run(name, func(t *testing.T) {
			var committed []byte
			for _, reversed := range []bool{false, true} {
				w := sp223New(t, sp223Ample())
				a := w.transition(ConvergenceFamilyCEB, "PREPARED_ACK", 50, true)
				b := a
				switch name {
				case "same-subject-family":
					b = w.transition(ConvergenceFamilyCEB, "PREPARED_ACK", 51, true)
				case "same-subject-cross-family":
					b = w.transition(ConvergenceFamilyRecoveryCEB, "PREPARED_ACK", 50, true)
				case "different-subjects-same-family":
					b = w.transition(ConvergenceFamilyCEB, "PREPARED_ACK", 51, false)
					b.token = []byte("OTHER-abcdef")
					w.admit(b)
				}
				keyA, _, err := w.records.encode(a)
				require.NoError(t, err)
				keyB, _, err := w.records.encode(b)
				require.NoError(t, err)
				if name == "same-instance" {
					require.Equal(t, keyA, keyB)
				} else {
					require.NotEqual(t, keyA, keyB)
				}
				first, second := a, b
				if reversed {
					first, second = b, a
				}
				root := r41AssertConcurrentCreation(t, w, first, second)
				if !reversed {
					committed = root
				} else {
					require.Equal(t, committed, root, "equal committed inputs must produce the same root in either creation order")
				}
			}
		})
	}
}

// Part A E.17.5 L10502: all registered family/phase pairs, including the
// same phase spelling in different families, compete at the one records
// owner. Same-subject cases share the action and lineage where encoded;
// different subjects use independent actions. Each has its own predecessor
// context. Each producer is the labelled ConvergenceFamilyOwner fixture. This
// tests the identity/creation boundary, not whether a producer's actual
// lifecycle permits two particular live operations on one subject.
func TestQualR41SP223ConcurrentCreationEveryPhasePair(t *testing.T) {
	pairs := sp223FamilyPhases()
	require.Len(t, pairs, 29) // same admitted inventory as TestQualSP223EveryFamilyAndPhaseThroughTheProductionHost
	for i, aPair := range pairs {
		for _, bPair := range pairs[i+1:] {
			t.Run(aPair[0]+"/"+aPair[1]+"__"+bPair[0]+"/"+bPair[1], func(t *testing.T) {
				for _, sameSubject := range []bool{false, true} {
					name := "different-subjects"
					if sameSubject {
						name = "same-subject"
					}
					t.Run(name, func(t *testing.T) {
						var committed []byte
						for _, reversed := range []bool{false, true} {
							w := sp223New(t, sp223Ample())
							a := w.transition(aPair[0], aPair[1], 50, true)
							b := w.transition(bPair[0], bPair[1], 51, false)
							if sameSubject {
								// Isolate the family/phase namespace from the action
								// and (where present in both encodings) lineage.
								b.action, b.digest = bytes.Clone(a.action), bytes.Clone(a.digest)
								if a.context != nil && b.context != nil {
									b.context.lineage = bytes.Clone(a.context.lineage)
								}
							} else {
								b.token = []byte("OTHER-abcdef")
							}
							// Repeated target is not an identity or an allocation.
							b.target = bytes.Clone(a.target)
							w.admit(b)
							keyA, _, err := w.records.encode(a)
							require.NoError(t, err)
							keyB, _, err := w.records.encode(b)
							require.NoError(t, err)
							require.NotEqual(t, keyA, keyB)
							first, second := a, b
							if reversed {
								first, second = b, a
							}
							root := r41AssertConcurrentCreation(t, w, first, second)
							if !reversed {
								committed = root
							} else {
								require.Equal(t, committed, root, "equal committed inputs must produce the same root in either creation order")
							}
						}
					})
				}
			})
		}
	}
}
