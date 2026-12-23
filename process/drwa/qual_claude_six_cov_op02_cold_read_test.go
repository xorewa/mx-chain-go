package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The untagged importer's OP02 cold capture: it opens the selected native
// header only through the existing prior reader, refuses every missing or
// mismatched input without opening a block, and a refusal after a previous
// capture leaves nothing open.
func TestQualClaudeSixOP02ColdReadCapturesOnlyTheSelectedNativeHeader(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	shard := w.shard(0, 1, func(*sp238SSetupShard) {})
	x := x53P7NewInitialFixture(t, shard, w.token())
	f := x.owner
	header, ok := f.header.(*block.HeaderV3)
	require.True(t, ok)
	hash := bytes.Clone(x.binding.Executing)
	require.Equal(t, hash, f.executing)
	f.EndBlock(false)
	require.Nil(t, f.executing)
	require.Nil(t, f.holderPrior.active)

	closed := func(t *testing.T) {
		t.Helper()
		require.Nil(t, f.executing)
		require.Nil(t, f.header)
		require.Nil(t, f.holderPrior.active)
	}
	otherShard := *header
	otherShard.ShardID++
	foreign := bytes.Clone(hash)
	foreign[0] ^= 0xff
	refusals := map[string]func() error{
		"nil importer": func() error { return (*FinalityImport)(nil).beginOP02ColdRead(header, hash) },
		"nil header":   func() error { return f.beginOP02ColdRead(nil, hash) },
		"legacy header": func() error {
			return f.beginOP02ColdRead(&block.Header{ShardID: header.ShardID, Nonce: header.Nonce}, hash)
		},
		"other shard":  func() error { return f.beginOP02ColdRead(&otherShard, hash) },
		"short hash":   func() error { return f.beginOP02ColdRead(header, hash[:len(hash)-1]) },
		"foreign hash": func() error { return f.beginOP02ColdRead(header, foreign) },
		"no prior owner": func() error {
			saved := f.holderPrior
			f.holderPrior = nil
			defer func() { f.holderPrior = saved }()
			return f.beginOP02ColdRead(header, hash)
		},
		"no activation": func() error {
			saved := f.args.Activation
			f.args.Activation = nil
			defer func() { f.args.Activation = saved }()
			return f.beginOP02ColdRead(header, hash)
		},
		"inactive coordinates": func() error {
			saved := f.args.Activation
			var epoch uint32
			var round uint64
			f.args.Activation = func(e uint32, r uint64) error { epoch, round = e, r; return errors.New("not active") }
			defer func() { f.args.Activation = saved }()
			err := f.beginOP02ColdRead(header, hash)
			require.Equal(t, header.GetEpoch(), epoch, "activation is asked for the selected header's own epoch")
			require.Equal(t, header.GetRound(), round, "activation is asked for the selected header's own round")
			return err
		},
	}
	for name, refuse := range refusals {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, refuse(), ErrFinalityImport)
			closed(t)
		})
	}
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"pending activation", vm.DRWAWorkPending, vm.DRWAPending},
		{"local activation", func(e error) error { return vm.DRWALocalRecordFault("test activation source", e) }, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("test activation source unavailable")
			saved := f.args.Activation
			f.args.Activation = func(uint32, uint64) error { return tc.wrap(cause) }
			defer func() { f.args.Activation = saved }()
			err := f.beginOP02ColdRead(header, hash)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			closed(t)
		})
	}

	require.NoError(t, f.beginOP02ColdRead(header, hash))
	require.Equal(t, hash, f.executing)
	require.Same(t, header, f.header)
	require.Equal(t, header.GetEpoch(), f.epoch)
	require.NotNil(t, f.holderPrior.active)
	require.Equal(t, hash, f.holderPrior.active.executing)
	read := f.NativeInitialActiveProfileReader(x.source)
	require.NotNil(t, read)
	profile, err := read(x.header)
	require.NoError(t, err)
	require.Equal(t, x.minimum.profileDigest, profile, "the captured parent serves the native INITIAL profile read")

	// A refused capture first closes the open one: nothing of the earlier
	// selected header survives.
	require.ErrorIs(t, f.beginOP02ColdRead(header, foreign), ErrFinalityImport)
	closed(t)
}
