package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2, item 2: OQ-1 (B) on the process shard metachain-header walk. The
// walk reports to the retention owner's one policy point
// (drwa.InitialHistoryAvailabilityPolicy). SYNTHETIC TEST-ONLY metachain
// headers (entry 253).

type j2PolicySource struct {
	*jShardCheckpointSource
	missing  map[string]bool
	tampered map[string][]byte
	verified []string
	refused  []error
}

func (s *j2PolicySource) RetainedMetaHeader(hash []byte) ([]byte, error) {
	if s.missing[string(hash)] {
		return nil, storage.ErrKeyNotFound // the production retention owner's miss
	}
	if raw, ok := s.tampered[string(hash)]; ok {
		return raw, nil
	}
	return s.jShardCheckpointSource.RetainedMetaHeader(hash)
}

func (s *j2PolicySource) InitialHistoryUnavailable(walk string, err error) error {
	if walk != InitialHistoryWalkShardMeta {
		return errors.New("unexpected walk " + walk)
	}
	if !errors.Is(err, ErrInitialHistoryUnavailable) && !errors.Is(err, ErrInitialCheckpointCorrupt) &&
		!errors.Is(err, ErrInitialHistoryCorrupt) {
		return err
	}
	s.refused = append(s.refused, err)
	return errors.Join(vm.DRWAConfigFault("policy"), err)
}

func (s *j2PolicySource) InitialHistoryVerified(walk string) { s.verified = append(s.verified, walk) }

func newJ2PolicyChain(t *testing.T, seed int64) (*jMetaChain, *j2PolicySource) {
	m := newJMetaChain(t, seed)
	s := &j2PolicySource{jShardCheckpointSource: m.source, missing: map[string]bool{}, tampered: map[string][]byte{}}
	m.x.f.args.Source = s
	return m, s
}

func (m *jMetaChain) runWith(source RetainedMetaHeaderReader) error {
	history := m.history()
	var err error
	for range 10000 {
		reader := &nativeInitialShardMetaReader{owner: m.x.f, source: source,
			remaining: m.x.f.args.RecipientEvidenceBytes, fullDepth: true}
		err = reader.verify(history, func([]byte, bool) error { return nil })
		if !errors.Is(err, vm.ErrDRWANativeWorkPending) {
			break
		}
	}
	m.x.f.initialShardHistoryMu.Lock()
	m.x.f.initialShardHistory = nil
	m.x.f.initialShardHistoryMu.Unlock()
	return err
}

func TestQualClaudeJ2OQ1ShardMetaWalkNotHeld(t *testing.T) {
	m, s := newJ2PolicyChain(t, 11)
	m.extend(t, 40, 1, 0)
	s.missing[string(m.hashes[6])] = true // an old retained metachain header this node lost
	err := m.runWith(s)
	require.ErrorIs(t, err, ErrInitialHistoryUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Len(t, s.refused, 1, "the walk reports to the one policy point")
	require.Empty(t, s.verified)
	require.Nil(t, m.checkpoint(t))

	// Supplied: the walk verifies it and reports verification.
	delete(s.missing, string(m.hashes[6]))
	require.NoError(t, m.runWith(s))
	require.Equal(t, []string{InitialHistoryWalkShardMeta}, s.verified)
	require.NotNil(t, m.checkpoint(t))

	// With the checkpoint, headers below it may be gone.
	cp := m.checkpoint(t)
	for k := uint64(2); k < cp.XNonce; k++ {
		s.missing[string(m.hashes[k])] = true
	}
	m.extend(t, 2, 0, 0)
	require.NoError(t, m.runWith(s))
	require.Len(t, s.refused, 1)
}

// Only the walk's own ancestor reads mark absence; the anchor reads of the
// executing block's references keep the existing node-local class.
func TestQualClaudeJ2OQ1ShardMetaAnchorReadsUnchanged(t *testing.T) {
	m, s := newJ2PolicyChain(t, 12)
	m.extend(t, 5, 0, 0)
	s.missing[string(m.hashes[3])] = true
	reader := &nativeInitialShardMetaReader{owner: m.x.f, source: s, remaining: m.x.f.args.RecipientEvidenceBytes}
	_, err := reader.read(m.hashes[3])
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInitialHistoryUnavailable)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = reader.readWalk(m.hashes[3])
	require.ErrorIs(t, err, ErrInitialHistoryUnavailable)
	// Any other retention error is not absence.
	reader.source = m.source
	_, err = reader.readWalk(m.x.f.args.Hasher.Compute("unknown"))
	require.NotErrorIs(t, err, ErrInitialHistoryUnavailable)
}

func TestQualClaudeJ2OQ1ShardMetaCorruptCheckpoint(t *testing.T) {
	m, s := newJ2PolicyChain(t, 13)
	m.extend(t, 40, 1, 0)
	require.NoError(t, m.runWith(s))
	for identity, raw := range m.source.checkpoints {
		raw = append([]byte(nil), raw...)
		raw[len(raw)/2] ^= 0x01
		m.source.checkpoints[identity] = raw
	}
	m.extend(t, 1, 0, 0)
	err := m.runWith(s)
	require.ErrorIs(t, err, ErrInitialCheckpointCorrupt)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Len(t, s.refused, 1)
}

// Tampered supplied metachain history is node-local corruption: reported to
// the policy point (stop, marker), never pending.
func TestQualClaudeJ2OQ1ShardMetaTamperedHistoryStops(t *testing.T) {
	m, s := newJ2PolicyChain(t, 14)
	m.extend(t, 30, 1, 0)
	raw := append([]byte(nil), m.x.source.raw[string(m.hashes[8])]...)
	raw[len(raw)-1] ^= 0x01
	s.tampered[string(m.hashes[8])] = raw
	err := m.runWith(s)
	require.ErrorIs(t, err, ErrInitialHistoryCorrupt)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Len(t, s.refused, 1)
	require.Nil(t, m.checkpoint(t))
}

// The process shard metachain-header walk under the per-block extension: a
// quiet period longer than retention (old metachain headers pruned), one walk
// invocation per metachain block; afterwards the INITIAL operation completes
// at once. Without the extension the history is gone and the policy stops it.
func TestQualClaudeJ2QuietPeriodShardMetaExtension(t *testing.T) {
	const quiet, retained = 200, 30
	for _, extend := range []bool{true, false} {
		m, s := newJ2PolicyChain(t, 31)
		m.extend(t, 10, 1, 0)
		require.NoError(t, m.runWith(s))
		maxReads := 0
		for b := 0; b < quiet; b++ {
			m.extend(t, 1, 0, 0)
			if tip := len(m.hashes) - 1; tip > retained {
				s.missing[string(m.hashes[tip-retained])] = true
			}
			if !extend {
				continue
			}
			before := m.x.source.reads
			reader := &nativeInitialShardMetaReader{owner: m.x.f, source: s, remaining: m.x.f.args.RecipientEvidenceBytes, fullDepth: true}
			require.NoError(t, reader.verify(m.history(), func([]byte, bool) error { return nil }), "block %d", b)
			m.x.f.initialShardHistory = nil
			maxReads = max(maxReads, m.x.source.reads-before)
		}
		err := m.runWith(s)
		if extend {
			require.NoError(t, err)
			require.Empty(t, s.refused)
			require.LessOrEqual(t, maxReads, 8, "bounded reads per idle block")
			t.Logf("shard metachain walk: quiet %d, retention %d, at most %d reads per idle block", quiet, retained, maxReads)
			continue
		}
		require.ErrorIs(t, err, ErrInitialHistoryUnavailable)
		require.Len(t, s.refused, 1)
	}
}
