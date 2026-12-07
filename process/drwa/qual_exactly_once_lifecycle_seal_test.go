package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// Exactly-once application of the setup seal (SETUP_SEALED) on an execution
// shard (LifecycleSeal.Apply, the DRWALifecycleSeal built-in's owner). Its
// acknowledgement is keyed on {token, phase} with the epoch and the binding
// hash as value; the lifecycle record moves SETUP -> SETUP_SEALED once; a
// repeat is the same epoch and binding, after the binding was checked against
// the shard's current CEB, and writes nothing.

type eoSeal struct {
	n       *sp238SNode
	ceb     *sp238CEB
	binding []byte
}

func eoSealNew(t *testing.T) *eoSeal {
	t.Helper()
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[(ceb.body.supplyOriginShard+1)%3]
	sp238SMadeReady(t, n, ceb)
	_, err := n.store.Commit()
	require.NoError(t, err)
	return &eoSeal{n: n, ceb: ceb, binding: sp238SSealBinding(t, ceb)}
}

// apply runs one seal through a fresh owner, reverting what a refusal wrote.
func (s *eoSeal) apply(t *testing.T, token []byte, epoch uint64, phase string, binding []byte) (bool, error) {
	t.Helper()
	snapshot := s.n.store.JournalLen()
	applied, err := sp238SSealOwner(t, s.n, s.n.withSetup()).Apply(token, epoch, phase, binding)
	if err != nil {
		require.NoError(t, s.n.store.RevertToSnapshot(snapshot))
	}
	return applied, err
}

func (s *eoSeal) seal(t *testing.T) (bool, error) {
	t.Helper()
	return s.apply(t, s.ceb.body.token, 1, "SETUP_SEALED", s.binding)
}

func (s *eoSeal) sealed(t *testing.T) bool {
	t.Helper()
	return string(s.n.value(sp238SLifecycleKey(sp238SToken))) == string(sp238SLifecycle(sp238SToken, 1, "SETUP_SEALED"))
}

func TestQualExactlyOnceLifecycleSealDuplicateWritesNothing(t *testing.T) {
	s := eoSealNew(t)
	applied, err := s.seal(t)
	require.NoError(t, err)
	require.True(t, applied)
	_, err = s.n.store.Commit()
	require.NoError(t, err)
	item := s.n.value(sp238SSealStateKey())
	eoUnchanged(t, s.n.store, "the same seal again", func() error {
		applied, err = s.seal(t)
		return err
	})
	require.False(t, applied)
	require.Equal(t, item, s.n.value(sp238SSealStateKey()))
	require.True(t, s.sealed(t))
}

func TestQualExactlyOnceLifecycleSealUnboundFieldsNeverApplyAgain(t *testing.T) {
	s := eoSealNew(t)
	_, err := s.seal(t)
	require.NoError(t, err)
	_, err = s.n.store.Commit()
	require.NoError(t, err)
	item := s.n.value(sp238SSealStateKey())
	for label, run := range map[string]func() (bool, error){
		"binding re-encoded": func() (bool, error) { return s.apply(t, s.ceb.body.token, 1, "SETUP_SEALED", eoReencoded(s.binding)) },
		"another epoch":      func() (bool, error) { return s.apply(t, s.ceb.body.token, 2, "SETUP_SEALED", s.binding) },
		"another token":      func() (bool, error) { return s.apply(t, []byte("OTHER-abcdef"), 1, "SETUP_SEALED", s.binding) },
		"another binding":    func() (bool, error) { return s.apply(t, s.ceb.body.token, 1, "SETUP_SEALED", sp238SReady(t, s.ceb)) },
	} {
		eoRefused(t, s.n.store, label, func() error {
			applied, e := run()
			require.False(t, applied, label)
			return e
		})
	}
	require.Equal(t, item, s.n.value(sp238SSealStateKey()))
	require.True(t, s.sealed(t))
}

func TestQualExactlyOnceLifecycleSealAfterRestart(t *testing.T) {
	s := eoSealNew(t)
	_, err := s.seal(t)
	require.NoError(t, err)
	root, err := s.n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, s.n.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	var applied bool
	eoUnchanged(t, s.n.store, "the same seal after restart", func() error {
		applied, err = s.seal(t)
		return err
	})
	require.False(t, applied)
}

func TestQualExactlyOnceLifecycleSealAfterRollback(t *testing.T) {
	s := eoSealNew(t)
	root, snapshot := eoState(t, s.n.store)
	_, err := s.seal(t)
	require.NoError(t, err)
	require.NoError(t, s.n.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, s.n.store)
	require.Equal(t, root, after)
	require.False(t, s.sealed(t))
	applied, err := s.seal(t)
	require.NoError(t, err)
	require.True(t, applied, "exactly one later seal")
	eoUnchanged(t, s.n.store, "again after the later seal", func() error {
		applied, err = s.seal(t)
		return err
	})
	require.False(t, applied)
}

func TestQualExactlyOnceLifecycleSealTwiceInOneBlock(t *testing.T) {
	s := eoSealNew(t)
	first, err := s.seal(t)
	require.NoError(t, err)
	var second bool
	eoUnchanged(t, s.n.store, "the second in the same block", func() error {
		second, err = s.seal(t)
		return err
	})
	require.True(t, first)
	require.False(t, second)
	_, err = s.n.store.Commit()
	require.NoError(t, err)
	require.True(t, s.sealed(t))
}
