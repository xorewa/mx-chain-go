package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y09CheckpointFaultSource struct {
	*jShardCheckpointSource
	readErr, writeErr error
}

func TestQualY09ShardCheckpointStepNoIdentityAndMatchingSplice(t *testing.T) {
	f := &FinalityImport{}
	current := &block.MetaBlock{Nonce: 7}
	noIdentity := &initialShardHistoryCursor{}
	noIdentity.trackShardCheckpointAnchor(current, 7)
	require.False(t, noIdentity.anchorStarted)
	spliced, err := f.afterShardCheckpointStep(noIdentity, current, 0)
	require.NoError(t, err)
	require.False(t, spliced)
	require.Nil(t, noIdentity.anchor)

	identity := bytes.Repeat([]byte{0x51}, 32)
	hash := bytes.Repeat([]byte{0x52}, 32)
	cursor := &initialShardHistoryCursor{checkpointIdentity: identity, ChildHash: hash,
		Next: bytes.Repeat([]byte{0x53}, 32), CarriedDigest: bytes.Repeat([]byte{0x54}, 32)}
	saved := cursor.shardCheckpointState(current.Nonce)
	cursor.checkpoint = saved
	spliced, err = f.afterShardCheckpointStep(cursor, current, 0)
	require.NoError(t, err)
	require.True(t, spliced)
	require.Nil(t, cursor.checkpoint)
	require.Same(t, saved, cursor.anchor, "the matching checkpoint becomes the next anchor")
}

func (s *y09CheckpointFaultSource) ReadInitialShardHistoryCheckpoint(identity []byte) ([]byte, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.jShardCheckpointSource.ReadInitialShardHistoryCheckpoint(identity)
}

func (s *y09CheckpointFaultSource) WriteInitialShardHistoryCheckpoint(identity, raw []byte) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	return s.jShardCheckpointSource.WriteInitialShardHistoryCheckpoint(identity, raw)
}

func TestQualY09ShardCheckpointStoreFailuresAndBounds(t *testing.T) {
	m := newJMetaChain(t, 9)
	f := m.x.f
	reader := &nativeInitialShardMetaReader{owner: f, source: m.source}
	identity, err := reader.shardCheckpointIdentity(m.history())
	require.NoError(t, err)
	copyInitial := f.args.MetaControlInitial
	f.args.MetaControlInitial = nil
	_, err = reader.shardCheckpointIdentity(m.history())
	require.ErrorIs(t, err, ErrFinalityImport)
	f.args.MetaControlInitial = copyInitial

	hash := f.args.Hasher.Compute("checkpoint field")
	c := &initialShardCheckpoint{Version: initialShardCheckpointVersion, Identity: identity,
		XHash: hash, Next: hash, CarriedDigest: hash}
	oversize := *c
	oversize.Identity = bytes.Repeat([]byte{7}, 2000)
	_, err = f.shardCheckpointDigest(&oversize)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, f.saveShardCheckpoint(&oversize), ErrFinalityImport)
	require.NoError(t, f.saveShardCheckpoint(c))
	loaded, err := f.loadShardCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, c.Digest, loaded.Digest)

	faults := &y09CheckpointFaultSource{jShardCheckpointSource: m.source}
	f.args.Source = faults
	readFailure := errors.New("checkpoint read failed")
	faults.readErr = readFailure
	_, err = f.loadShardCheckpoint(identity)
	require.ErrorIs(t, err, readFailure)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	faults.readErr = nil
	writeFailure := errors.New("checkpoint write failed")
	faults.writeErr = writeFailure
	err = f.saveShardCheckpoint(c)
	require.ErrorIs(t, err, writeFailure)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
