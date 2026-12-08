package hooks

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualRev17NativeHeaderLeasePanicCleanup(t *testing.T) {
	for _, panicAt := range []int{1, 2} {
		name := "native_acquisition"
		if panicAt == 2 {
			name = "typed_validation"
		}
		t.Run(name, func(t *testing.T) {
			bh, op, context := headerOperation(t)
			enabled := bh.drwaTime.enabled
			sentinel := errors.New("synthetic native validation panic")
			calls := 0
			op.enabled = func() bool {
				calls++
				if calls == panicAt {
					panic(sentinel)
				}
				return true
			}
			require.PanicsWithValue(t, sentinel, func() { _, _, _, _ = context.Lease() })
			require.Zero(t, bh.drwaTime.leases.Load())
			require.True(t, bh.mutCurrentHdr.TryLock())
			bh.mutCurrentHdr.Unlock()

			op.enabled = enabled
			_, _, release, err := context.Lease()
			require.NoError(t, err)
			require.EqualValues(t, 1, bh.drwaTime.leases.Load(), "successful acquisition transfers ownership")
			release()
			require.Zero(t, bh.drwaTime.leases.Load())
			op.end()
			_, end, err := bh.BeginDRWAHeaderEvaluation()
			require.NoError(t, err)
			end()
			require.True(t, bh.drwaTime.gate.TryLock())
			bh.drwaTime.gate.Unlock()
		})
	}
}

func TestQualRev17HeaderBeginPanicCleanup(t *testing.T) {
	bh, op, _ := headerOperation(t)
	op.end()
	bh.drwaTime.enabledAt = func(uint32, uint64) bool { return true }
	original := bh.marshalizer
	sentinel := errors.New("synthetic candidate hash panic")
	bh.marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { panic(sentinel) }}
	header := &block.HeaderV3{Epoch: 10, TimestampMs: 1234567}
	require.PanicsWithValue(t, sentinel, func() { _, _, _ = bh.BeginDRWAHeaderEvaluationForHeader(header) })
	require.True(t, bh.drwaTime.gate.TryLock())
	bh.drwaTime.gate.Unlock()
	require.True(t, bh.mutCurrentHdr.TryLock())
	bh.mutCurrentHdr.Unlock()
	require.Nil(t, bh.drwaTime.active.Load())
	bh.marshalizer = original
	_, end, err := bh.BeginDRWAHeaderEvaluationForHeader(header)
	require.NoError(t, err)
	end()
}

func TestQualRev17ClosedTimeExactError(t *testing.T) {
	bh, op, context := headerOperation(t)
	got, err := bh.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.Same(t, context, got)
	// Model the instant after Close stores closed=true, before invalidation.
	// Even a previously recorded native time error cannot replace this answer.
	op.timeError = errors.New("previous time dependency error")
	bh.drwaTime.closed.Store(true)
	got, err = bh.EvaluatedHeaderTimeContext()
	require.Nil(t, got)
	require.Equal(t, ht.ErrInactiveHeaderTime, err)
	_, _, release, err := context.Lease()
	require.Nil(t, release)
	require.Equal(t, ht.ErrInactiveHeaderTime, err)
	require.Zero(t, bh.drwaTime.leases.Load())
	op.end()
	bh.drwaTime.enabled = func() bool {
		t.Fatal("closed native proposal consulted the activation predicate")
		return false
	}
	install, end, err := bh.BeginDRWAHeaderEvaluationForHeader(bh.currentHdr)
	require.NoError(t, err)
	require.NotNil(t, install)
	require.NotNil(t, end)
	end()
	require.Nil(t, bh.drwaTime.active.Load())
	_, _, err = bh.BeginDRWAHeaderEvaluation()
	require.Equal(t, ht.ErrInactiveHeaderTime, err)
}
