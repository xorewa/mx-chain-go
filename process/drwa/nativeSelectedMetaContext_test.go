package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/stretchr/testify/require"
)

type c2jSelectedMetaSource struct {
	FinalityEvidenceSource
	active             bool
	calls              []string
	err                error
	activeChecks       int
	withdrawAfterFirst bool
}

func (s *c2jSelectedMetaSource) SelectedMetaContextActive(data.ShardHeaderHandler) bool {
	s.activeChecks++
	if s.withdrawAfterFirst && s.activeChecks > 1 {
		return false
	}
	return s.active
}
func (s *c2jSelectedMetaSource) CaptureValidatedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	s.calls = append(s.calls, "capture")
	return s.err
}
func (s *c2jSelectedMetaSource) PrepareSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64, []byte, uint64) error {
	s.calls = append(s.calls, "prepare")
	return s.err
}
func (s *c2jSelectedMetaSource) CompleteSelectedMetaContext(data.ShardHeaderHandler, []byte, []byte, uint64) error {
	s.calls = append(s.calls, "complete")
	return s.err
}

func TestC2JCanonicalInitialPredecessorSourceGate(t *testing.T) {
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Round: 7}
	source := &c2jSelectedMetaSource{active: true}
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 0, Source: source,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Activation: func(uint32, uint64) error { return nil }, RecipientEvidenceBytes: 1024}}
	hash, err := core.CalculateHash(owner.args.Marshaller, owner.args.Hasher, header)
	require.NoError(t, err)
	require.True(t, owner.SelectedMetaContextCaptureEnabled(header))
	require.False(t, owner.SelectedMetaContextActive(header), "ordinary execution has no protected effect")
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0))
	require.Empty(t, source.calls, "validation precedes the protected effect")
	owner.executing, owner.selectedMetaNeeded = hash, true
	require.True(t, owner.SelectedMetaContextActive(header))
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash[:len(hash)-1], hash, 0), ErrFinalityImport)
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash, hash[:len(hash)-1], 0), ErrFinalityImport)
	require.Empty(t, source.calls, "invalid identities cannot reach the retained source")
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash, owner.args.Hasher.Compute("stale tracker"), 0), ErrFinalityImport)
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0))
	require.ErrorIs(t, owner.PrepareSelectedMetaContext(header, hash, owner.args.Hasher.Compute("commit-time replacement"), 0, nil, 0),
		ErrFinalityImport, "commit preparation cannot replace the validation-time predecessor")
	require.NoError(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0))
	require.NoError(t, owner.CompleteSelectedMetaContext(header, hash, nil, 0))
	require.Equal(t, []string{"capture", "capture", "prepare", "complete"}, source.calls)
	require.ErrorIs(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0), ErrFinalityImport,
		"commit cannot invent a validation capture")

	source.err = errors.New("native source failed")
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0), source.err)
	require.ErrorIs(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0), source.err)
	require.ErrorIs(t, owner.CompleteSelectedMetaContext(header, hash, nil, 0), source.err)

	owner.args.Source = nil
	require.False(t, owner.SelectedMetaContextCaptureEnabled(header))
	require.False(t, owner.SelectedMetaContextActive(header))
	require.NoError(t, owner.CaptureValidatedMetaContext(header, nil, nil, 0))
	require.NoError(t, owner.PrepareSelectedMetaContext(header, nil, nil, 0, nil, 0))
	require.NoError(t, owner.CompleteSelectedMetaContext(header, nil, nil, 0))

	owner.args.Activation = func(uint32, uint64) error { return errors.New("before activation") }
	require.False(t, owner.SelectedMetaContextCaptureEnabled(header))
	require.False(t, owner.SelectedMetaContextActive(header))
	require.False(t, owner.SelectedMetaContextActive(&block.HeaderV3{ShardID: 1}))
	require.False(t, owner.SelectedMetaContextActive(nil))
}

func TestC2JCanonicalInitialPredecessorRegistrationEffectGate(t *testing.T) {
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Round: 7}
	source := &c2jSelectedMetaSource{active: true}
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 0, Source: source,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Activation: func(uint32, uint64) error { return nil }, RecipientEvidenceBytes: 1024}}
	hash, err := core.CalculateHash(owner.args.Marshaller, owner.args.Hasher, header)
	require.NoError(t, err)
	owner.registrationApplication = &registrationAckShardApplication{
		executing: hash, items: []registrationFreshApplication{{}},
	}
	require.True(t, owner.SelectedMetaContextActive(header))
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0))
	require.Equal(t, []string{"capture"}, source.calls)
}

func TestC2JCanonicalInitialPredecessorCaptureRefreshAndWithdrawal(t *testing.T) {
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Round: 7}
	source := &c2jSelectedMetaSource{active: true}
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 0, Source: source,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Activation: func(uint32, uint64) error { return nil }, RecipientEvidenceBytes: 1024}}
	hash, err := core.CalculateHash(owner.args.Marshaller, owner.args.Hasher, header)
	require.NoError(t, err)
	first, next := owner.args.Hasher.Compute("first predecessor"), owner.args.Hasher.Compute("replacement predecessor")
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, first, 3))
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, next, 4))
	require.Equal(t, next, owner.selectedMetaValidated[string(hash)].pre,
		"an unselected observation can refresh an earlier predecessor")
	require.Equal(t, uint64(4), owner.selectedMetaValidated[string(hash)].nonce)
	require.Empty(t, source.calls, "unselected observations cannot retain history")

	owner.executing, owner.selectedMetaNeeded = hash, true
	source.withdrawAfterFirst, source.activeChecks = true, 0
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash, next, 4), ErrFinalityImport,
		"withdrawing the source between capture gating and retention must fail closed")
	require.Empty(t, source.calls)

	marshalFailure := errors.New("selected header marshal unavailable")
	owner.args.Marshaller = &mock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) {
		return nil, marshalFailure
	}}
	require.False(t, owner.SelectedMetaContextActive(header), "a header without a native identity cannot activate")
}

func TestC2JCanonicalInitialPredecessorCaptureLeaseIsBounded(t *testing.T) {
	header := &block.HeaderV3{ShardID: 0, Epoch: 3, Round: 7}
	source := &c2jSelectedMetaSource{active: true}
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: 0, Source: source,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Activation: func(uint32, uint64) error { return nil }, RecipientEvidenceBytes: 1}}
	hash, err := core.CalculateHash(owner.args.Marshaller, owner.args.Hasher, header)
	require.NoError(t, err)
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0),
		"an ordinary candidate skips a lease that cannot fit")
	require.Empty(t, owner.selectedMetaValidated)
	owner.executing, owner.selectedMetaNeeded = hash, true
	require.ErrorIs(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0), ErrFinalityImport)
	require.ErrorIs(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0), ErrFinalityImport,
		"a protected effect cannot recreate an ordinary validation lease that did not fit")
	require.Empty(t, source.calls)
}

func TestC2JCanonicalInitialPredecessorRevertWithdrawsPreparedCommit(t *testing.T) {
	owner := &FinalityImport{selectedMetaCommitHash: []byte("prepared block")}
	owner.EndBlock(false)
	require.Empty(t, owner.selectedMetaCommitHash)

	owner.selectedMetaCommitHash = []byte("committed block")
	owner.EndBlock(true)
	require.Equal(t, []byte("committed block"), owner.selectedMetaCommitHash,
		"the native CommitBlock hook still needs the committed preparation")
}
