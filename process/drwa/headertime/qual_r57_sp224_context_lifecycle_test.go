package headertime_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualR57SP224WithHeaderTimeRefusesDifferentLiveOwner(t *testing.T) {
	p := clock(t)
	current := begin(t, p)
	other := clock(t)
	foreign := begin(t, other)
	require.NotSame(t, current, foreign)
	want := &vmcommon.VMOutput{ReturnMessage: "synthetic callback result"}
	calls := 0
	execute := func() (*vmcommon.VMOutput, error) {
		calls++
		return want, nil
	}
	assertCurrent := func(owner *ht.EvaluatedHeaderTime, context *ht.HeaderTimeContext) {
		t.Helper()
		got, err := owner.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		require.Same(t, context, got)
		ms, err := got.Milliseconds()
		require.NoError(t, err)
		require.Equal(t, ht.HeaderMilliseconds(1234567), ms)
	}
	assertCurrent(p, current)
	assertCurrent(other, foreign)
	out, err := ht.WithHeaderTime(p, current, execute)
	require.NoError(t, err)
	require.Same(t, want, out)
	require.Equal(t, 1, calls)

	out, err = ht.WithHeaderTime(p, foreign, execute)
	require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
	require.Nil(t, out)
	require.Equal(t, 1, calls, "rejected context must not invoke the callback")
	assertCurrent(p, current)
	assertCurrent(other, foreign)

	out, err = ht.WithHeaderTime(p, current, execute)
	require.NoError(t, err)
	require.Same(t, want, out)
	require.Equal(t, 2, calls)
}

func TestQualR57SP224LeaseRefusesReplacedContext(t *testing.T) {
	p := clock(t)
	old := begin(t, p)
	ms, epoch, release, err := old.Lease()
	require.NoError(t, err)
	require.NotNil(t, release)
	release()
	require.Equal(t, ht.HeaderMilliseconds(1234567), ms)
	require.Equal(t, uint32(10), epoch)

	current, err := p.BeginBound(&block.HeaderV3{Epoch: 10, ShardID: 1, TimestampMs: 1234568},
		func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	require.NotSame(t, old, current)
	assertCurrent := func() {
		t.Helper()
		got, err := p.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		require.Same(t, current, got)
		ms, epoch, release, err := got.Lease()
		require.NoError(t, err)
		require.NotNil(t, release)
		release()
		require.Equal(t, ht.HeaderMilliseconds(1234568), ms)
		require.Equal(t, uint32(10), epoch)
	}
	assertCurrent()

	ms, epoch, release, err = old.Lease()
	if release != nil {
		release()
	}
	require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
	require.Zero(t, ms)
	require.Zero(t, epoch)
	require.Nil(t, release)
	assertCurrent()
}
