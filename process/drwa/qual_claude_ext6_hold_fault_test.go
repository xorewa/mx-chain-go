package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

type ext6HoldRecorder struct {
	RegistrationAckSourceRetention
	result error
	seen   []error
	header *process.DRWANativeWindowFault
}

func (r *ext6HoldRecorder) RecordRegistrationAckHoldFault(err error) error {
	r.seen = append(r.seen, err)
	var fault *process.DRWANativeWindowFault
	if errors.As(err, &fault) {
		r.header = fault
	}
	return r.result
}

type ext6PlainRetention struct {
	RegistrationAckSourceRetention
}

// EXT-6 site 1: the prepare path hands a failed hold to the retention owner.
// Accepted (capacity, or a durably recorded confined fault): the native
// commit continues and this execution's registrations stay unheld. Refused,
// or an owner without the classification: today's refusal is kept.
func TestQualClaudeExt6PrepareHoldFault(t *testing.T) {
	header := &block.HeaderV3{ShardID: 1, Nonce: 9}
	holdErr := errors.New("hold refused")

	accepted := &ext6HoldRecorder{}
	c := &registrationAckShardApplication{retention: accepted}
	require.NoError(t, c.holdFault(header, holdErr))
	require.True(t, c.failed)
	require.Len(t, accepted.seen, 1)
	require.ErrorIs(t, accepted.seen[0], holdErr)
	require.Equal(t, &process.DRWANativeWindowFault{Operation: "hold registration ACK source", SelfShard: 1, HeaderShard: 1, Nonce: 9, Err: holdErr}, accepted.header)

	refused := &ext6HoldRecorder{result: holdErr}
	c = &registrationAckShardApplication{retention: refused}
	require.ErrorIs(t, c.holdFault(header, holdErr), holdErr)
	require.False(t, c.failed)

	c = &registrationAckShardApplication{retention: &ext6PlainRetention{}}
	require.ErrorIs(t, c.holdFault(header, holdErr), holdErr)
	require.False(t, c.failed)
}

// An accepted hold fault leaves the execution unprepared: the post-commit
// confirmation reports the registration source unavailable (logged by
// EndBlock), never a held source.
func TestQualClaudeExt6AcceptedHoldFaultNeverConfirms(t *testing.T) {
	c := &registrationAckShardApplication{retention: &ext6HoldRecorder{}, executing: []byte("h"),
		items: []registrationFreshApplication{{key: []byte("k")}}}
	require.NoError(t, c.holdFault(&block.HeaderV3{}, errors.New("capacity")))
	require.ErrorIs(t, c.commit(&block.HeaderV3{}, []byte("h")), ErrRegistrationAckUnavailable)
}

// ext6ClassifyingRecorder accepts exactly what the factory owner classifies
// as a hold capacity refusal of this kind (the over-evidence sentinel).
type ext6ClassifyingRecorder struct {
	RegistrationAckSourceRetention
	seen []error
}

func (r *ext6ClassifyingRecorder) RecordRegistrationAckHoldFault(err error) error {
	r.seen = append(r.seen, err)
	if errors.Is(err, ErrRegistrationAckHoldOverEvidence) {
		return nil
	}
	return err
}

// EXT-6: a pending registration whose authenticated account plus data proof
// path exceeds the hold's evidence frame (RecipientEvidenceBytes) used to
// refuse the block commit (CommitBlockProposalState -> same nonce retried):
// the pre-read at the native-record budget passes, the retaining read at the
// evidence frame refuses with a plain ErrRegistrationAckUnavailable. It is now
// its own capacity refusal of that hold; other refusals keep their error.
func TestQualClaudeExt6HoldOverEvidenceIsCapacity(t *testing.T) {
	w := newClaudeRegackPendingWorld(t)
	c := w.app()
	item := c.items[0]
	root, err := w.store.RootHash()
	require.NoError(t, err)
	_, accountProof, dataProof, err := c.paths.ReadRegistrationApplicationPaths(item.key, 65536)
	require.NoError(t, err)
	path := registrationProofBytes(accountProof, dataProof)
	require.Positive(t, path)

	// The path fits the frame: held.
	w.owner.args.NativeRecordBytes = 65536
	w.owner.args.RecipientEvidenceBytes = path
	require.NoError(t, c.holdPendingItem(w.next, w.nextHash, w.nextRaw, root, item))
	require.NotNil(t, w.observer.selected)
	w.observer.selected, w.observer.refs = nil, nil

	// One byte over the frame: the over-evidence capacity refusal.
	w.owner.args.RecipientEvidenceBytes = path - 1
	err = c.holdPendingItem(w.next, w.nextHash, w.nextRaw, root, item)
	require.ErrorIs(t, err, ErrRegistrationAckHoldOverEvidence)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Nil(t, w.observer.selected)
	// Other refusals of the same hold are not marked over-evidence.
	err = c.holdPendingItem(w.next, w.nextHash, w.nextRaw, bytes.Repeat([]byte{5}, len(root)), item)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.False(t, errors.Is(err, ErrRegistrationAckHoldOverEvidence))

	// Without a classifying owner the commit is refused as before; with the
	// owner's classification the native commit proceeds, nothing is held,
	// and the execution confirms no held source.
	plain := c.retention
	require.ErrorIs(t, c.prepare(w.next, w.nextHash), ErrRegistrationAckHoldOverEvidence)
	c.pendingRoot = nil
	recorder := &ext6ClassifyingRecorder{RegistrationAckSourceRetention: plain}
	c.retention = recorder
	require.NoError(t, c.prepare(w.next, w.nextHash))
	require.True(t, c.failed)
	require.False(t, c.prepared)
	require.Len(t, recorder.seen, 1)
	require.Nil(t, w.observer.selected)
	require.ErrorIs(t, c.commit(w.next, w.nextHash), ErrRegistrationAckUnavailable)
	c.retention = plain

	// The later capture route reads the same exact path under the same
	// frame: it is refused deterministically, not retried into a hold.
	reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)},
		Marshaller: w.owner.args.Marshaller, Hasher: w.owner.args.Hasher,
		EnableEpochsHandler:  &recipientSourceEpochFlags{EnableEpochsHandler: w.owner.args.RecipientProofFlags, epoch: w.next.GetEpoch()},
		MaxTrieLevelInMemory: w.owner.args.RecipientProofTrieDepth})
	require.NoError(t, err)
	_, err = reader.readFrom(func(AccountItemWitness) ([]byte, interface{}, error) { return root, nil, nil }, core.SystemAccountAddress, item.key,
		AccountItemWitness{AccountProof: accountProof, DataProof: dataProof}, 65536)
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err = readRegistrationProofPath(reader, selectedRegistrationAck{key: item.key, expected: item.value},
			nativeRegistrationAppliedSource{hash: w.nextHash, nonce: w.next.GetNonce()}, root, path-1)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	}
	_, err = readRegistrationProofPath(reader, selectedRegistrationAck{key: item.key, expected: item.value},
		nativeRegistrationAppliedSource{hash: w.nextHash, nonce: w.next.GetNonce()}, root, path)
	require.NoError(t, err)
}
