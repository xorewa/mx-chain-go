package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The ready-queue tests in nativeRecipientReadyQueue_test.go exercise the
// successful FIFO. These cases present encoded protected records to the same
// reader and check that a rejected promotion cannot change the block journal.
func TestY07RecipientReadyPromotionRefusesCommittedCorruption(t *testing.T) {
	for _, tc := range []struct {
		name      string
		seed      func(*testing.T, *qualScopedFixture, []byte, []byte, []byte, int)
		wantErr   bool
		wantCause bool
	}{
		{name: "no_waiting_queue"},
		{name: "empty_waiting_queue", seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, _ []byte, size int) {
			qualRecordPut(t, f.store, waitKey, make([]byte, 2*size))
		}},
		{name: "short_pointer", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, _ []byte, _ int) {
			qualRecordPut(t, f.store, waitKey, []byte{1})
		}},
		{name: "one_empty_half", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, effect []byte, size int) {
			pointer := make([]byte, 2*size)
			copy(pointer, effect)
			qualRecordPut(t, f.store, waitKey, pointer)
		}},
		{name: "malformed_stale_node", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, id, effect []byte, _ int) {
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			qualRecordPut(t, f.store, recipientReadyNodeKey(id), []byte{2})
		}},
		{name: "stale_node_with_bad_root", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, id, effect []byte, size int) {
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			qualRecordPut(t, f.store, recipientReadyNodeKey(id), recipientReadyNodeBytes(recipientReadyNode{head: effect, version: 7}, size))
			qualRecordPut(t, f.store, recipientReadyRootKey, []byte{2})
		}},
		{name: "bad_root_before_append", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, effect []byte, _ int) {
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			qualRecordPut(t, f.store, recipientReadyRootKey, []byte{2})
		}},
		{name: "malformed_tail", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, effect []byte, size int) {
			tail := f.records.codec.hasher.Compute("previous ready identity")
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			qualRecordPut(t, f.store, recipientReadyRootKey, recipientReadyRootBytes(recipientReadyRoot{first: tail, last: tail, present: true}, size))
			qualRecordPut(t, f.store, recipientReadyNodeKey(tail), []byte{2})
		}},
		{name: "linked_tail", wantErr: true, wantCause: true, seed: func(t *testing.T, f *qualScopedFixture, waitKey, _, effect []byte, size int) {
			tail := f.records.codec.hasher.Compute("previous ready identity")
			next := f.records.codec.hasher.Compute("unexpected successor")
			qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), effect...))
			qualRecordPut(t, f.store, recipientReadyRootKey, recipientReadyRootBytes(recipientReadyRoot{first: tail, last: tail, present: true}, size))
			qualRecordPut(t, f.store, recipientReadyNodeKey(tail), recipientReadyNodeBytes(recipientReadyNode{head: effect, version: 6, next: next}, size))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			_, err = f.store.Commit()
			require.NoError(t, err)
			boundary, err := NewRollbackContainment(f.store)
			require.NoError(t, err)
			owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
				EnableOQ4DestinationExemptBudget: true}
			head := f.records.codec.hasher.Compute("promoted head")
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			id, err := recipientReadyID(waitKey, owner.codec.hasher.Size())
			require.NoError(t, err)
			effect := f.records.codec.hasher.Compute("waiting effect")
			if tc.seed != nil {
				tc.seed(t, f, waitKey, id, effect, owner.codec.hasher.Size())
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.promoteWait(op, 10, head, 7)
			})
			if tc.wantErr {
				require.Error(t, err)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				if tc.wantCause {
					require.True(t, errors.Is(err, errRecipientPendingRecord), "cause lost: %v", err)
				}
			} else {
				require.NoError(t, err)
			}
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
			account, err = owner.codec.state.systemAccount()
			require.NoError(t, err)
			root, _, err := account.RetrieveValue(recipientReadyRootKey)
			require.NoError(t, err)
			if tc.name == "stale_node_with_bad_root" || tc.name == "bad_root_before_append" || tc.name == "malformed_tail" || tc.name == "linked_tail" {
				require.NotEmpty(t, root, "the encoded pre-state is preserved")
			} else {
				require.Empty(t, root, "no ready root is created")
			}
		})
	}
}

type y07ReadyReadFault struct {
	state.UserAccountHandler
	key   []byte
	cause error
	hit   bool
}

func (a *y07ReadyReadFault) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		a.hit = true
		return nil, 0, a.cause
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestY07RecipientReadyStoreFaultKeepsCauseAndLocalClass(t *testing.T) {
	f := qualScopedNew(t)
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	size := f.records.codec.hasher.Size()
	id := f.records.codec.hasher.Compute("ready node with a faulty store read")
	for _, tc := range []struct {
		name string
		key  []byte
		read func(state.UserAccountHandler) error
	}{
		{"root", recipientReadyRootKey, func(a state.UserAccountHandler) error {
			_, e := recipientReadyRootRead(a, size)
			return e
		}},
		{"node", recipientReadyNodeKey(id), func(a state.UserAccountHandler) error {
			_, e := recipientReadyNodeRead(a, id, size)
			return e
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("synthetic ready-store read fault")
			fault := &y07ReadyReadFault{UserAccountHandler: account, key: tc.key, cause: cause}
			err := tc.read(fault)
			require.True(t, fault.hit)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

func TestY07RecipientReadyDecodedRootAndLinksAreDeterministic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		key    func([]byte) []byte
		value  func([]byte, []byte, int) []byte
		decode func(state.UserAccountHandler, []byte, int) error
	}{
		{"root_flag", func([]byte) []byte { return recipientReadyRootKey }, func(_, _ []byte, size int) []byte {
			return append([]byte{2}, make([]byte, 2*size)...)
		}, func(a state.UserAccountHandler, _ []byte, size int) error {
			_, e := recipientReadyRootRead(a, size)
			return e
		}},
		{"root_missing_last", func([]byte) []byte { return recipientReadyRootKey }, func(id, _ []byte, size int) []byte {
			return recipientReadyRootBytes(recipientReadyRoot{present: true, first: id}, size)
		}, func(a state.UserAccountHandler, _ []byte, size int) error {
			_, e := recipientReadyRootRead(a, size)
			return e
		}},
		{"node_flag", recipientReadyNodeKey, func(id, head []byte, size int) []byte {
			raw := recipientReadyNodeBytes(recipientReadyNode{head: head, version: 7}, size)
			raw[0] = 2
			return raw
		}, func(a state.UserAccountHandler, id []byte, size int) error {
			_, e := recipientReadyNodeRead(a, id, size)
			return e
		}},
		{"node_self_link", recipientReadyNodeKey, func(id, head []byte, size int) []byte {
			return recipientReadyNodeBytes(recipientReadyNode{head: head, version: 7, next: id}, size)
		}, func(a state.UserAccountHandler, id []byte, size int) error {
			_, e := recipientReadyNodeRead(a, id, size)
			return e
		}},
		{"node_empty_link", recipientReadyNodeKey, func(_, head []byte, size int) []byte {
			raw := recipientReadyNodeBytes(recipientReadyNode{head: head, version: 7}, size)
			raw[0] = 1
			return raw
		}, func(a state.UserAccountHandler, id []byte, size int) error {
			_, e := recipientReadyNodeRead(a, id, size)
			return e
		}},
		{"node_unflagged_link", recipientReadyNodeKey, func(_, head []byte, size int) []byte {
			raw := recipientReadyNodeBytes(recipientReadyNode{head: head, version: 7}, size)
			copy(raw[1+size+8:], head)
			return raw
		}, func(a state.UserAccountHandler, id []byte, size int) error {
			_, e := recipientReadyNodeRead(a, id, size)
			return e
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			size := f.records.codec.hasher.Size()
			id := f.records.codec.hasher.Compute("exact ready identity")
			head := f.records.codec.hasher.Compute("exact queued head")
			qualRecordPut(t, f.store, tc.key(id), tc.value(id, head, size))
			_, err := f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			err = tc.decode(account, id, size)
			require.ErrorIs(t, err, errRecipientPendingRecord)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func TestY07RecipientReadyRetentionKeepsContentAndStoreClasses(t *testing.T) {
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	// A committed ready root of the wrong width is a content error when a
	// writer tries to replace it. The store read fault below uses this same
	// physical account and key, so only the error source differs.
	qualRecordPut(t, f.store, recipientReadyRootKey, []byte{2})
	_, err = f.store.Commit()
	require.NoError(t, err)
	before, err := f.store.RootHash()
	require.NoError(t, err)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	owner := &recipientPendingRecords{budget: f.records}
	value := recipientReadyRootBytes(recipientReadyRoot{}, f.records.codec.hasher.Size())
	err = owner.saveReady(account, 10, recipientReadyRootKey, value)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"store_fault", func(cause error) error { return cause }, vm.DRWANodeLocal},
		{"pending_read", vm.DRWAWorkPending, vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := errors.New("synthetic destination-exempt store read")
			fault := &y07ReadyReadFault{UserAccountHandler: account, key: []byte(scopedDestinationExemptKey), cause: tc.wrap(cause)}
			err := owner.saveReady(fault, 10, recipientReadyRootKey, value)
			require.True(t, fault.hit)
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
		})
	}
	// The counter is also a committed input on the ready writer path. A bad
	// counter must retain its content cause and deterministic class.
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), []byte{2})
	_, err = f.store.Commit()
	require.NoError(t, err)
	corruptRoot, err := f.store.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, before, corruptRoot, "the test committed corrupt bytes")
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	err = owner.saveReady(account, 10, recipientReadyRootKey, value)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, corruptRoot, after, "the rejected write leaves the corrupt pre-state unchanged")
}

func TestY07RecipientReadyWaitEffectSeparatesCommittedBytesAndStoreFault(t *testing.T) {
	f := qualScopedNew(t)
	effect := f.records.codec.hasher.Compute("effect selected by committed ready queue")
	key := append([]byte(recipientPendingPrefix), effect...)
	owner := &recipientPendingRecords{codec: f.records.codec}
	account, err := owner.codec.state.systemAccount()
	require.NoError(t, err)
	_, err = owner.readEffect(account, effect)
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "missing committed effect")
	qualRecordPut(t, f.store, key, []byte{2})
	_, err = f.store.Commit()
	require.NoError(t, err)
	account, err = owner.codec.state.systemAccount()
	require.NoError(t, err)
	_, err = owner.readEffect(account, effect)
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "malformed committed effect")
	cause := errors.New("synthetic effect-store read fault")
	fault := &y07ReadyReadFault{UserAccountHandler: account, key: key, cause: cause}
	_, err = owner.readEffect(fault, effect)
	require.True(t, fault.hit)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY07RecipientReadyWaitPointerCorruptionIsDeterministic(t *testing.T) {
	for _, pop := range []bool{false, true} {
		t.Run(map[bool]string{false: "append", true: "pop"}[pop], func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			_, err = f.store.Commit()
			require.NoError(t, err)
			boundary, err := NewRollbackContainment(f.store)
			require.NoError(t, err)
			owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
				EnableOQ4DestinationExemptBudget: true}
			head := owner.codec.hasher.Compute("queued head with malformed pointer")
			effect := owner.codec.hasher.Compute("queued effect with malformed pointer")
			if !pop {
				record := recipientPendingRecord{effect: effect, envelopeHash: owner.codec.hasher.Compute("envelope"),
					originalHash: owner.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
					destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
					gasPrice: 1, retainedUnits: 100, dependencies: []recipientDependency{{head: head, version: 7}},
					reason: "CLASSIFICATION", phase: recipientEffectPending}
				err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, owner.write(op, 10, record)
				})
				require.NoError(t, err)
			}
			waitKey, err := recipientWaitKey(owner.codec, head, 7)
			require.NoError(t, err)
			qualRecordPut(t, f.store, waitKey, []byte{2})
			_, err = f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				if pop {
					_, e := owner.popWait(op, 10, head, 7)
					return nil, e
				}
				return nil, owner.appendWait(op, 10, effect, head, 7)
			})
			require.ErrorIs(t, err, errRecipientPendingRecord)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

func TestY07RecipientPopWaitRefusesNonemptyFirstWithEmptyLast(t *testing.T) {
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err = f.store.Commit()
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
		EnableOQ4DestinationExemptBudget: true}
	head := owner.codec.hasher.Compute("inconsistent wait head")
	effect := owner.codec.hasher.Compute("inconsistent wait effect")
	record := recipientPendingRecord{effect: effect, envelopeHash: owner.codec.hasher.Compute("envelope"),
		originalHash: owner.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
		destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
		gasPrice: 1, retainedUnits: 100, dependencies: []recipientDependency{{head: head, version: 7}},
		reason: "CLASSIFICATION", phase: recipientEffectPending}
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		if e := owner.write(op, 10, record); e != nil {
			return nil, e
		}
		return nil, owner.appendWait(op, 10, effect, head, 7)
	})
	require.NoError(t, err)
	waitKey, err := recipientWaitKey(owner.codec, head, 7)
	require.NoError(t, err)
	qualRecordPut(t, f.store, waitKey, append(bytes.Clone(effect), make([]byte, len(effect))...))
	_, err = f.store.Commit()
	require.NoError(t, err)
	before, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, e := owner.popWait(op, 10, head, 7)
		return nil, e
	})
	require.ErrorIs(t, err, errRecipientPendingRecord)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, f.store.JournalLen())
}

func TestY07RecipientReserveSeparatesCommittedCounterAndReadFault(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"malformed", []byte{2}},
		{"future_epoch", func() []byte { raw := make([]byte, 32); binary.BigEndian.PutUint64(raw[16:], 11); return raw }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), tc.value)
			_, err := f.store.Commit()
			require.NoError(t, err)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			err = f.records.reserve(account, 10, 100)
			require.ErrorIs(t, err, errScopedAdmission)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	cause := errors.New("synthetic OQ4 reserve read fault")
	fault := &y07ReadyReadFault{UserAccountHandler: account, key: []byte(scopedDestinationExemptKey), cause: cause}
	err = f.records.reserve(fault, 10, 100)
	require.True(t, fault.hit)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY07RecipientPendingWriteRefusesEncodedContentWithoutLocalClass(t *testing.T) {
	for _, tc := range []string{"malformed_prior", "invalid_transition", "missing_terminal", "retention_refusal", "invalid_next_encoding"} {
		t.Run(tc, func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			record := recipientPendingRecord{effect: f.records.codec.hasher.Compute("pending writer effect"),
				envelopeHash: f.records.codec.hasher.Compute("envelope"), originalHash: f.records.codec.hasher.Compute("original"),
				source: bytes.Repeat([]byte{1}, 32), destination: bytes.Repeat([]byte{2}, 32),
				origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1}, gasPrice: 1,
				retainedUnits: 100, dependencies: []recipientDependency{{head: f.records.codec.hasher.Compute("unmet head"), version: 7}},
				reason: "CLASSIFICATION", phase: recipientEffectPending}
			key := append([]byte(recipientPendingPrefix), record.effect...)
			next := record
			wantCause := errRecipientPendingRecord
			switch tc {
			case "malformed_prior":
				qualRecordPut(t, f.store, key, []byte{2})
			case "invalid_transition":
				raw, e := encodeRecipientPendingRecord(f.records.codec, record)
				require.NoError(t, e)
				qualRecordPut(t, f.store, key, raw)
				next.phase, next.outcomeHash = recipientEffectApplied, f.records.codec.hasher.Compute("outcome")
			case "missing_terminal":
				next.phase, next.outcomeHash = recipientEffectApplied, f.records.codec.hasher.Compute("outcome")
			case "retention_refusal":
				qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), []byte{2})
				wantCause = errScopedAdmission
			case "invalid_next_encoding":
				next.effect = []byte{2}
			}
			_, err = f.store.Commit()
			require.NoError(t, err)
			boundary, err := NewRollbackContainment(f.store)
			require.NoError(t, err)
			owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
				EnableOQ4DestinationExemptBudget: true}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.write(op, 10, next)
			})
			require.ErrorIs(t, err, wantCause)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
}

type y07PendingFaultAccounts struct {
	state.AccountsAdapter
	key   []byte
	cause error
	write bool
	hit   bool
}

func (a *y07PendingFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	found, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return found, err
	}
	return &y07PendingFaultAccount{UserAccountHandler: found.(state.UserAccountHandler), owner: a}, nil
}

type y07PendingFaultAccount struct {
	state.UserAccountHandler
	owner *y07PendingFaultAccounts
}

func (a *y07PendingFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if !a.owner.write && bytes.Equal(key, a.owner.key) {
		a.owner.hit = true
		return nil, 0, a.owner.cause
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func (a *y07PendingFaultAccount) SaveKeyValue(key, value []byte) error {
	if a.owner.write && bytes.Equal(key, a.owner.key) {
		a.owner.hit = true
		return a.owner.cause
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

func TestY07RecipientPendingWriteKeepsNodeStoreFaultCause(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(map[bool]string{false: "read", true: "write"}[write], func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			_, err = f.store.Commit()
			require.NoError(t, err)
			record := recipientPendingRecord{effect: f.records.codec.hasher.Compute("faulted pending writer effect"),
				envelopeHash: f.records.codec.hasher.Compute("envelope"), originalHash: f.records.codec.hasher.Compute("original"),
				source: bytes.Repeat([]byte{1}, 32), destination: bytes.Repeat([]byte{2}, 32),
				origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1}, gasPrice: 1,
				retainedUnits: 100, dependencies: []recipientDependency{{head: f.records.codec.hasher.Compute("unmet head"), version: 7}},
				reason: "CLASSIFICATION", phase: recipientEffectPending}
			key := append([]byte(recipientPendingPrefix), record.effect...)
			cause := errors.New("synthetic pending-record store fault")
			fault := &y07PendingFaultAccounts{AccountsAdapter: f.store, key: key, cause: cause, write: write}
			f.records.codec.state.accounts = fault
			boundary, err := NewRollbackContainment(fault)
			require.NoError(t, err)
			owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
				EnableOQ4DestinationExemptBudget: true}
			before, err := f.store.RootHash()
			require.NoError(t, err)
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, owner.write(op, 10, record)
			})
			require.True(t, fault.hit)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}
