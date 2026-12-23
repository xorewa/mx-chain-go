package drwa

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// c18ProofSource is the node's evidence source whose proof read of one hash
// fails with the given error; every other read is the native source's.
type c18ProofSource struct {
	FinalityEvidenceSource
	hash  []byte
	err   error
	calls int
}

func (s *c18ProofSource) Proof(shard uint32, hash []byte) (data.HeaderProofHandler, error) {
	if bytes.Equal(hash, s.hash) {
		s.calls++
		return nil, s.err
	}
	return s.FinalityEvidenceSource.Proof(shard, hash)
}

// c18PlainAccount is an account handler that holds no storage.
type c18PlainAccount struct{ address []byte }

func (a *c18PlainAccount) AddressBytes() []byte { return a.address }
func (a *c18PlainAccount) IncreaseNonce(uint64) {}
func (a *c18PlainAccount) GetNonce() uint64     { return 0 }
func (a *c18PlainAccount) IsInterfaceNil() bool { return a == nil }

type c18PlainAccountFactory struct{ state.AccountFactory }

func (f *c18PlainAccountFactory) CreateAccount(address []byte) (vmcommon.AccountHandler, error) {
	return &c18PlainAccount{address: bytes.Clone(address)}, nil
}

// c18StoragelessAccountDecoder decodes the committed system account and then
// presents it without a data trie: the system account of a state that holds
// no protected item.
type c18StoragelessAccountDecoder struct {
	marshal.Marshalizer
	calls int
}

func (m *c18StoragelessAccountDecoder) Unmarshal(obj interface{}, raw []byte) error {
	err := m.Marshalizer.Unmarshal(obj, raw)
	if user, ok := obj.(state.UserAccountHandler); ok && err == nil {
		m.calls++
		user.SetRootHash(nil)
	}
	return err
}

// c18RequireProofPathAccountGuards: the retained proof path decodes the
// system account with this node's own account factory and codec. A factory
// fault is returned with its own cause and class; an account that is not a
// user account, or a system account without storage, holds no source item.
func c18RequireProofPathAccountGuards(t *testing.T, reader *ResultAccountReader, selected selectedRegistrationAck,
	applied nativeRegistrationAppliedSource, limit int) {
	t.Helper()
	got, err := readRegistrationProofPath(reader, selected, applied, applied.root, limit)
	require.NoError(t, err)
	require.Equal(t, selected.expected, got.value)

	factory, codec := reader.accountFactory, reader.args.Marshaller
	defer func() { reader.accountFactory, reader.args.Marshaller = factory, codec }()
	cause := errors.New("test-only account factory unavailable")
	for _, failure := range []error{vm.DRWALocalRecordFault("account factory", cause), cause} {
		reader.accountFactory = &proofAccountFactoryFault{AccountFactory: factory, failure: failure}
		_, err = readRegistrationProofPath(reader, selected, applied, applied.root, limit)
		require.Same(t, failure, err, "the factory's own error is returned")
		require.Equal(t, vm.ClassOfDRWAError(failure), vm.ClassOfDRWAError(err))
	}
	reader.accountFactory = &c18PlainAccountFactory{AccountFactory: factory}
	_, err = readRegistrationProofPath(reader, selected, applied, applied.root, limit)
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	reader.accountFactory = factory

	decoder := &c18StoragelessAccountDecoder{Marshalizer: codec}
	reader.args.Marshaller = decoder
	_, err = readRegistrationProofPath(reader, selected, applied, applied.root, limit)
	require.Equal(t, 1, decoder.calls)
	require.Same(t, ErrRegistrationAckUnavailable, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	reader.args.Marshaller = codec

	got, err = readRegistrationProofPath(reader, selected, applied, applied.root, limit)
	require.NoError(t, err)
	require.Equal(t, selected.expected, got.value, "every guard above restored")
}

// c18ConcurrentProjection is the observed retention whose source record
// read, from its reads-th call on, already holds the projection that another
// capture retained in the meantime. Its retain counts every call.
type c18ConcurrentProjection struct {
	*registrationAckSourceObserver
	from, reads, retains int
	projection           RegistrationAckRecordSnapshot
}

func (c *c18ConcurrentProjection) RegistrationAckSourceRecords(ref RegistrationAckReferenceSnapshot) ([]RegistrationAckRecordSnapshot, error) {
	c.reads++
	records, err := c.registrationAckSourceObserver.RegistrationAckSourceRecords(ref)
	if err != nil || c.reads < c.from {
		return records, err
	}
	return append(records, c.projection), nil
}

func (c *c18ConcurrentProjection) RetainRegistrationAck(value *RegistrationAckRetainedSelection) error {
	c.retains++
	return c.registrationAckSourceObserver.RetainRegistrationAck(value)
}

// c18RequireProjectionWindowBounds: the projecting metachain block M is
// searched only through the committed link window below the selected B. An
// empty window, or a window whose size is not the one its committed ring
// slots were written under (a slot then holds another nonce), authenticates
// no M: the capture is the deterministic unavailable refusal and retains
// nothing.
func c18RequireProjectionWindowBounds(t *testing.T, witness *RegistrationAckWitnessService, token []byte,
	selected selectedRegistrationAck, ref RegistrationAckReferenceSnapshot, retained *registrationAckSourceObserver,
	records []RegistrationAckRecordSnapshot, projectionNonce uint64) {
	t.Helper()
	window := witness.selection.owner.metaLink
	entries := window.entries
	defer func() { window.entries = entries }()
	require.Greater(t, selected.target.MetaNonce, projectionNonce+1, "the fixture's M is below B-1")
	for _, bound := range []uint64{0, selected.target.MetaNonce - projectionNonce - 1} {
		window.entries = bound
		err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, ref)
		require.Same(t, ErrRegistrationAckUnavailable, err, "window of %d entries", bound)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		_, held := retained.selected.Snapshot()
		require.Equal(t, records, held, "window of %d entries retains nothing", bound)
	}
}

// c18RequireConcurrentProjectionNoop: when the exact source already gained
// its projection between this capture's first record read and its re-read
// under the retention lock, the capture retains nothing more and succeeds.
func c18RequireConcurrentProjectionNoop(t *testing.T, witness *RegistrationAckWitnessService, token []byte,
	selected selectedRegistrationAck, ref RegistrationAckReferenceSnapshot, retained *registrationAckSourceObserver,
	records []RegistrationAckRecordSnapshot) {
	t.Helper()
	original := witness.retention
	defer func() { witness.retention = original }()
	concurrent := &c18ConcurrentProjection{registrationAckSourceObserver: retained, from: 2,
		projection: RegistrationAckRecordSnapshot{Unit: dataRetriever.MetaBlockUnit, Shard: core.MetachainShardId,
			Hash: selected.target.MetaHash, Record: []byte("projection retained by another capture")}}
	witness.retention = concurrent
	require.NoError(t, witness.captureRegistrationProjectedLinks(context.Background(), token, selected, ref))
	require.Equal(t, 2, concurrent.reads, "first scan and the re-read under the retention lock")
	require.Zero(t, concurrent.retains, "the projection is not retained twice")
	_, held := retained.selected.Snapshot()
	require.Equal(t, records, held)
}

// c18RequireProofDecodeClasses: the H and M proofs of a projection are both
// decoded before either failure is classified. Pending work without any
// local fault stays pending (never a refusal); two content refusals are the
// deterministic unavailable refusal. Nothing is retained either way.
func c18RequireProofDecodeClasses(t *testing.T, witness *RegistrationAckWitnessService, token []byte,
	selected selectedRegistrationAck, ref RegistrationAckReferenceSnapshot, retained *registrationAckSourceObserver,
	setCodec func(marshal.Marshalizer), codec marshal.Marshalizer) {
	t.Helper()
	defer setCodec(codec)
	pendingCause := errors.New("test-only H proof not yet held")
	for _, tc := range []struct {
		name       string
		hErr, mErr error
		class      vm.DRWAErrorClass
	}{
		{"pending-H-refused-M", vm.DRWAWorkPending(pendingCause), errors.New("test-only malformed M proof"), vm.DRWAPending},
		{"refused-H-refused-M", errors.New("test-only malformed H proof"), errors.New("test-only malformed M proof"), vm.DRWADeterministic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeRef, beforeRecords := retained.selected.Snapshot()
			decoder := &y11DualProofDecodeUnavailable{Marshalizer: codec, first: tc.hErr, second: tc.mErr}
			setCodec(decoder)
			err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, ref)
			setCodec(codec)
			require.Equal(t, 2, decoder.calls, "both proofs are decoded")
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			if tc.class == vm.DRWAPending {
				require.ErrorIs(t, err, pendingCause)
				require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
			} else {
				require.Same(t, ErrRegistrationAckUnavailable, err)
			}
			afterRef, afterRecords := retained.selected.Snapshot()
			require.Equal(t, beforeRef, afterRef)
			require.Equal(t, beforeRecords, afterRecords)
		})
	}
	// A pending H proof that its decoder wrapped once with context, beside a
	// local M fault: the local stop wins, the pending retry marker is dropped
	// and the pending diagnostic's own cause is kept.
	t.Run("context-wrapped-pending-H-local-M", func(t *testing.T) {
		localCause := errors.New("test-only local M proof read")
		hErr := fmt.Errorf("H proof decoder: %w", vm.DRWAWorkPending(pendingCause))
		mErr := vm.DRWALocalRecordFault("M proof", localCause)
		decoder := &y11DualProofDecodeUnavailable{Marshalizer: codec, first: hErr, second: mErr}
		setCodec(decoder)
		err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, ref)
		setCodec(codec)
		require.Equal(t, 2, decoder.calls)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorIs(t, err, localCause)
		require.ErrorIs(t, err, pendingCause, "the pending diagnostic's cause is kept")
		require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending, "a local stop never becomes a retry")
	})
}

// c18RequireOwnedProofReads: the projection's metachain proof is read from
// this node's own evidence source. A held entry without a proof is the
// deterministic unavailable refusal; a proof the source has not yet
// received stays pending work and a local source fault stays node-local,
// each with its cause. Nothing is retained.
func c18RequireOwnedProofReads(t *testing.T, witness *RegistrationAckWitnessService, token []byte,
	selected selectedRegistrationAck, ref RegistrationAckReferenceSnapshot, retained *registrationAckSourceObserver, mHash []byte) {
	t.Helper()
	owner := witness.selection.owner
	original := owner.args.Source
	defer func() { owner.args.Source = original }()
	beforeRef, beforeRecords := retained.selected.Snapshot()
	cause := errors.New("test-only metachain proof not yet received")
	for _, tc := range []struct {
		name  string
		err   error
		class vm.DRWAErrorClass
	}{
		{"held-without-proof", nil, vm.DRWADeterministic},
		{"pending", vm.DRWAWorkPending(cause), vm.DRWAPending},
		{"node-local", vm.DRWALocalRecordFault("metachain proof store", cause), vm.DRWANodeLocal},
	} {
		source := &c18ProofSource{FinalityEvidenceSource: original, hash: mHash, err: tc.err}
		owner.args.Source = source
		err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, ref)
		owner.args.Source = original
		require.Equal(t, 1, source.calls, tc.name)
		require.Equal(t, tc.class, vm.ClassOfDRWAError(err), tc.name)
		if tc.err == nil {
			require.Same(t, ErrRegistrationAckUnavailable, err, tc.name)
		} else {
			require.ErrorIs(t, err, cause, tc.name)
		}
		afterRef, afterRecords := retained.selected.Snapshot()
		require.Equal(t, beforeRef, afterRef, tc.name)
		require.Equal(t, beforeRecords, afterRecords, tc.name)
	}
}
