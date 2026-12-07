package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exactly-once application of the setup-phase carrier (SETUP_READY_ACK) on
// an execution shard (SetupShard, the DRWASetupPhase built-in's owner). Its
// records are keyed on the hash of the phase binding, which the shard checks
// against its own current CEB and dependencies; the acknowledgement item is
// this shard's item of exactly that binding. A repeat writes nothing.

type eoSetup struct {
	n       *sp238SNode
	binding []byte
}

func eoSetupNew(t *testing.T) *eoSetup {
	t.Helper()
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[(ceb.body.supplyOriginShard+1)%3]
	_, err := n.store.Commit()
	require.NoError(t, err)
	return &eoSetup{n: n, binding: sp238SReady(t, ceb)}
}

func (s *eoSetup) input() *vmcommon.ContractCallInput {
	return sp238SCall(s.n.shard, sp238SToken, 1, "SETUP_READY_ACK", s.binding)
}

// apply runs one call through a fresh owner as the processor enters it,
// reverting what a refused call wrote.
func (s *eoSetup) apply(t *testing.T, input *vmcommon.ContractCallInput) error {
	t.Helper()
	snapshot := s.n.store.JournalLen()
	_, err := s.n.withSetup().Function().ProcessBuiltinFunction(nil, nil, input)
	if err != nil {
		require.NoError(t, s.n.store.RevertToSnapshot(snapshot))
	}
	return err
}

func (s *eoSetup) ack() []byte {
	return s.n.value(append([]byte(convergenceAckPrefix), qualA38Hash(s.binding)...))
}

func TestQualExactlyOnceSetupPhaseDuplicateWritesNothing(t *testing.T) {
	s := eoSetupNew(t)
	require.NoError(t, s.apply(t, s.input()))
	_, err := s.n.store.Commit()
	require.NoError(t, err)
	ack := s.ack()
	require.NotEmpty(t, ack)
	eoUnchanged(t, s.n.store, "the same call again", func() error { return s.apply(t, s.input()) })
	require.Equal(t, ack, s.ack())
}

func TestQualExactlyOnceSetupPhaseUnboundFieldsNeverApplyAgain(t *testing.T) {
	s := eoSetupNew(t)
	require.NoError(t, s.apply(t, s.input()))
	_, err := s.n.store.Commit()
	require.NoError(t, err)
	ack := s.ack()
	more := s.input()
	more.GasProvided *= 4
	other := s.input()
	other.CurrentTxHash = []byte("another result hash")
	for label, input := range map[string]*vmcommon.ContractCallInput{"more gas": more, "another result hash": other} {
		eoUnchanged(t, s.n.store, label, func() error { return s.apply(t, input) })
	}
	for label, input := range map[string]*vmcommon.ContractCallInput{
		"binding re-encoded": sp238SCall(s.n.shard, sp238SToken, 1, "SETUP_READY_ACK", eoReencoded(s.binding)),
		"another epoch":      sp238SCall(s.n.shard, sp238SToken, 2, "SETUP_READY_ACK", s.binding),
		"another token":      sp238SCall(s.n.shard, "OTHER-abcdef", 1, "SETUP_READY_ACK", s.binding),
		"another phase":      sp238SCall(s.n.shard, sp238SToken, 1, "SETUP_SEALED", s.binding),
		"another shard":      sp238SCall((s.n.shard+1)%3, sp238SToken, 1, "SETUP_READY_ACK", s.binding),
	} {
		eoRefused(t, s.n.store, label, func() error { return s.apply(t, input) })
	}
	require.Equal(t, ack, s.ack())
}

func TestQualExactlyOnceSetupPhaseAfterRestart(t *testing.T) {
	s := eoSetupNew(t)
	require.NoError(t, s.apply(t, s.input()))
	root, err := s.n.store.Commit()
	require.NoError(t, err)
	require.NoError(t, s.n.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	eoUnchanged(t, s.n.store, "the same call after restart", func() error { return s.apply(t, s.input()) })
}

func TestQualExactlyOnceSetupPhaseAfterRollback(t *testing.T) {
	s := eoSetupNew(t)
	root, snapshot := eoState(t, s.n.store)
	require.NoError(t, s.apply(t, s.input()))
	require.NoError(t, s.n.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, s.n.store)
	require.Equal(t, root, after)
	require.Empty(t, s.ack())
	require.NoError(t, s.apply(t, s.input()), "exactly one later application")
	eoUnchanged(t, s.n.store, "again after the later application", func() error { return s.apply(t, s.input()) })
	require.NotEmpty(t, s.ack())
}

func TestQualExactlyOnceSetupPhaseTwiceInOneBlock(t *testing.T) {
	s := eoSetupNew(t)
	require.NoError(t, s.apply(t, s.input()))
	eoUnchanged(t, s.n.store, "the second in the same block", func() error { return s.apply(t, s.input()) })
	_, err := s.n.store.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, s.ack())
}
