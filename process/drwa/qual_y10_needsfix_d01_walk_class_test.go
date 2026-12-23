package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10D01MetaHeaderFault struct {
	*qualR24S03SelectedStateFixture
	failHash []byte
	calls    int
}

func (f *y10D01MetaHeaderFault) Header(shard uint32, hash []byte) (data.HeaderHandler, error) {
	if bytes.Equal(hash, f.failHash) {
		f.calls++
		return nil, storage.ErrDBIsClosed
	}
	return f.qualR24S03SelectedStateFixture.Header(shard, hash)
}

func TestY10D01CanonicalOriginalKeepsMetaWalkFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &y10D01MetaHeaderFault{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{
		sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	consumer, err := s.finality.fetch(s.finality.args.SelfShardID, history.states[0].Header)
	require.NoError(t, err)
	refs := consumer.header.(data.ShardHeaderHandler).GetMetaBlockHashes()
	require.NotEmpty(t, refs)
	native.failHash = bytes.Clone(refs[len(refs)-1])
	_, err = s.finality.walk(native.failHash, len(refs)+2)
	require.Equal(t, 1, native.calls)
	require.ErrorIs(t, err, storage.ErrDBIsClosed, "native meta walker returns its header store cause")
	native.calls = 0
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Equal(t, 1, native.calls, "canonical original reaches the native meta walker")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
