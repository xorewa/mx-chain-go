package drwa

import (
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C4: rollback containment under injected native faults.
//
// Target: RollbackContainment Execute/Commit/Recover/Abort
// (rollbackContainment.go) over two real AccountsDB stores whose native
// RevertToSnapshot, Commit and RecreateTrie can be made to fail (the existing
// qualNativeStore seam), with operations that succeed, fail, panic mid-write
// or re-enter the owner.
//
// Independent model (Part A P-05 L4958-4967, Part B L352, the component
// contract): a failed operation is rolled back in every store and the error
// returned is the operation's; a successful operation's output is held until
// the whole candidate commits and is then released exactly once, in order; a
// rollback, commit or interruption failure poisons the owner: no outputs are
// ever released and only Recover may follow; Recover rebuilds EVERY store at
// the committed boundary or keeps containment; re-entry during an operation
// is refused without effect; a closed owner accepts nothing.

const sp269Stores = 2

type sp269RollbackModel struct {
	failed, closed bool
	outputs        []string
	current        [sp269Stores]int64 // balance visible in the live store
	committed      [sp269Stores]int64 // balance at the owner's boundary roots
}

type sp269Panic struct{}

func sp269Balance(t *testing.T, s *qualNativeStore) int64 {
	a, err := s.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	return a.(state.UserAccountHandler).GetBalance().Int64()
}

func sp269RunRollback(t *testing.T, data []byte, stats sp269Stats) {
	s := &sp269Stream{data: data}
	stores := make([]*qualNativeStore, sp269Stores)
	for i := range stores {
		stores[i] = qualContainmentStore(t)
	}
	m := &sp269RollbackModel{}
	for i := range m.current {
		m.current[i], m.committed[i] = 100, 100
	}
	c, err := NewRollbackContainment(stores[0], stores[1])
	require.NoError(t, err)
	trace := &sp269Trace{}
	clearFaults := func() {
		for _, st := range stores {
			st.revertErr, st.commitErr, st.recreateErr = nil, nil, nil
		}
	}
	for step := 0; !s.exhausted(); step++ {
		clearFaults()
		switch op := s.intn(16); {
		case op < 6: // Execute
			kind := s.intn(10) // 0-4 succeed, 5-7 fail, 8 panic, 9 re-enter
			targets := [sp269Stores]bool{s.bool(), s.bool()}
			value := int64(1 + s.intn(250))
			faulty := -1
			if s.intn(4) == 0 {
				faulty = s.intn(sp269Stores)
				stores[faulty].revertErr = errors.New("injected revert failure")
			}
			nilOperation := s.intn(24) == 0
			label := "out-" + strconv.Itoa(step)
			original := errors.New("operation refused " + label)
			var reentry []error
			operation := func() (*vmcommon.VMOutput, error) {
				for i, st := range stores {
					if targets[i] {
						require.NoError(t, qualContainmentBalance(st, value))
					}
				}
				switch {
				case kind == 8:
					panic(sp269Panic{})
				case kind == 9:
					reentry = append(reentry, c.Execute(func() (*vmcommon.VMOutput, error) { return nil, nil }))
					_, _, e := c.Commit()
					reentry = append(reentry, e, c.Recover(), c.Abort())
					return &vmcommon.VMOutput{ReturnMessage: label}, nil
				case kind >= 5:
					return nil, original
				}
				return &vmcommon.VMOutput{ReturnMessage: label}, nil
			}
			trace.add("%d execute kind %d targets %v value %d revert-fault %d nil %v", step, kind, targets, value, faulty, nilOperation)
			var got error
			panicked := false
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, ok := r.(sp269Panic); !ok {
							panic(r)
						}
						panicked = true
					}
				}()
				if nilOperation {
					got = c.Execute(nil)
				} else {
					got = c.Execute(operation)
				}
			}()
			switch {
			case m.failed:
				require.Error(t, got, "a poisoned owner runs nothing\n%s", trace)
				require.False(t, panicked)
				stats.add("execute/poisoned")
			case m.closed:
				require.ErrorIs(t, got, ErrExecutionClosed, "%s", trace)
				stats.add("execute/closed")
			case nilOperation:
				require.ErrorIs(t, got, ErrInvalidOperation, "%s", trace)
				stats.add("execute/nil")
			case kind == 8:
				require.True(t, panicked, "%s", trace)
				for i := range targets {
					if targets[i] {
						m.current[i] = value
					}
				}
				m.failed, m.outputs = true, nil
				stats.add("execute/interrupted")
			case kind >= 5 && kind != 9:
				require.ErrorIs(t, got, original, "the operation's own error is returned\n%s", trace)
				if faulty >= 0 {
					// Every store but the faulty one is restored; the owner is poisoned.
					if targets[faulty] {
						m.current[faulty] = value
					}
					m.failed, m.outputs = true, nil
					stats.add("execute/rollback-fault")
				} else {
					stats.add("execute/rolled-back")
				}
			default:
				require.NoError(t, got, "%s", trace)
				for i := range targets {
					if targets[i] {
						m.current[i] = value
					}
				}
				m.outputs = append(m.outputs, label)
				if kind == 9 {
					require.Len(t, reentry, 4, "%s", trace)
					for _, e := range reentry {
						require.ErrorIs(t, e, ErrExecutionBusy, "re-entry is refused\n%s", trace)
					}
					stats.add("execute/reentry-refused")
				} else {
					stats.add("execute/ok")
				}
			}
		case op < 8: // Commit, possibly with a failing store
			faulty := -1
			if s.intn(3) == 0 {
				faulty = s.intn(sp269Stores)
				stores[faulty].commitErr = errors.New("injected commit failure")
			}
			trace.add("%d commit fault %d", step, faulty)
			roots, outputs, got := c.Commit()
			switch {
			case m.failed:
				require.Error(t, got, "%s", trace)
				require.Nil(t, outputs, "a poisoned owner releases nothing\n%s", trace)
				stats.add("commit/poisoned")
			case m.closed:
				require.ErrorIs(t, got, ErrExecutionClosed, "%s", trace)
				require.Nil(t, outputs, "%s", trace)
				stats.add("commit/closed")
			case faulty >= 0:
				require.Error(t, got, "%s", trace)
				require.Nil(t, outputs, "%s", trace)
				require.Nil(t, roots, "%s", trace)
				// Stores before the faulty one persisted; containment must
				// still rebuild them at the boundary on Recover.
				m.failed, m.outputs = true, nil
				stats.add("commit/fault")
			default:
				require.NoError(t, got, "%s", trace)
				require.Len(t, roots, sp269Stores, "%s", trace)
				var released []string
				for _, o := range outputs {
					if o == nil {
						released = append(released, "<nil output>")
						continue
					}
					released = append(released, o.ReturnMessage)
				}
				require.Equal(t, m.outputs, released, "every held output exactly once, in order\n%s", trace)
				m.closed, m.outputs = true, nil
				m.committed = m.current
				stats.add("commit/ok")
			}
		case op < 10: // Recover, possibly with a failing store
			faulty := -1
			if s.intn(3) == 0 {
				faulty = s.intn(sp269Stores)
				stores[faulty].recreateErr = errors.New("injected recreate failure")
			}
			trace.add("%d recover fault %d", step, faulty)
			got := c.Recover()
			switch {
			case !m.failed:
				require.ErrorIs(t, got, ErrExecutionClosed, "only a failed owner recovers\n%s", trace)
				stats.add("recover/not-failed")
			case faulty >= 0:
				require.Error(t, got, "%s", trace)
				// The healthy store was rebuilt; containment is kept.
				for i := range stores {
					if i != faulty {
						m.current[i] = m.committed[i]
					}
				}
				stats.add("recover/fault")
			default:
				require.NoError(t, got, "%s", trace)
				m.current = m.committed
				m.failed, m.closed = false, true
				stats.add("recover/ok")
			}
		case op < 11: // Abort
			trace.add("%d abort", step)
			got := c.Abort()
			switch {
			case m.failed:
				require.Error(t, got, "%s", trace)
				stats.add("abort/poisoned")
			case m.closed:
				require.ErrorIs(t, got, ErrExecutionClosed, "%s", trace)
				stats.add("abort/closed")
			default:
				require.NoError(t, got, "%s", trace)
				m.current = m.committed
				m.closed, m.outputs = true, nil
				stats.add("abort/ok")
			}
		default: // a fresh owner at the committed boundary once this one is closed
			if m.closed && !m.failed {
				trace.add("%d new owner", step)
				c, err = NewRollbackContainment(stores[0], stores[1])
				require.NoError(t, err, "a closed owner leaves committed stores\n%s", trace)
				m.closed = false
				stats.add("new-owner")
			}
		}
		for i, st := range stores {
			require.Equal(t, m.current[i], sp269Balance(t, st), "store %d balance\n%s", i, trace)
		}
	}
}

// TestQualSP269RollbackFaultCampaign is the recorded seeded budget of C4.
func TestQualSP269RollbackFaultCampaign(t *testing.T) {
	seeds, stream := sp269Budget(64, 2048)
	stats := sp269Stats{}
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("rollback-fault", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunRollback(t, data, stats) })
	}
	t.Logf("rollback containment: %d seeds x %d stream bytes; outcomes: %s", seeds, stream, stats)
}

// FuzzSP269RollbackContainment is the coverage-guided form of campaign C4.
func FuzzSP269RollbackContainment(f *testing.F) {
	for seed := 0; seed < 4; seed++ {
		f.Add(sp269SeedStream("rollback-fault", uint64(seed), 512))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		sp269RunRollback(t, data, nil)
	})
}
