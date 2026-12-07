package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exactly-once consumption of a bootstrap intent by registration
// (registrationRecords.consume under RegistryRegistration): the intent's key
// is its self-certifying identifier (the hash of its immutable identity and
// payload digest); consumption turns its OPEN record into CONSUMED and writes
// the token's association and activation records in the same journal.
//
// Exactly-once withdrawal of a scoped admission decision (SP2-31,
// scopedAdmissionRecords.withdraw): the tombstone is keyed on the decision
// identifier (scope, issuer, version), selecting a node-held decision whose
// body is taken from state; a withdrawn decision is never re-admitted.

type eoIntent struct {
	store   *qualNativeStore
	records *registrationRecords
	digest  []byte
	id      []byte
	manager []byte
}

func eoIntentNew(t *testing.T) *eoIntent {
	t.Helper()
	s, records, digest, id := qualRecordStore(t)
	return &eoIntent{store: s, records: records, digest: digest, id: id, manager: bytes.Repeat([]byte{0x22}, 32)}
}

// register runs one registration of the intent with a fresh owner over the
// store, and commits it.
func (i *eoIntent) register(t *testing.T, token string, digest, manager []byte, called *bool) error {
	t.Helper()
	r, boundary := qualRegistrationOwner(t, i.store, 4)
	create := qualRegistrationCreator(t, token)
	err := r.registerTokenForIntent(i.records, i.id, digest, manager, func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		*called = true
		return create(accounts)
	})
	if err != nil {
		return err
	}
	_, _, err = boundary.Commit()
	return err
}

func (i *eoIntent) status(t *testing.T) string {
	t.Helper()
	intent, err := i.records.intent(i.id)
	require.NoError(t, err)
	return intent.status
}

func TestQualExactlyOnceIntentConsumption(t *testing.T) {
	t.Run("duplicate and unbound fields", func(t *testing.T) {
		i := eoIntentNew(t)
		called := false
		require.NoError(t, i.register(t, "TOKEN-abcdef", i.digest, i.manager, &called))
		require.Equal(t, "CONSUMED", i.status(t))
		for label, try := range map[string]func(*bool) error{
			"the same registration again": func(c *bool) error { return i.register(t, "TOKEN-abcdef", i.digest, i.manager, c) },
			"another token":               func(c *bool) error { return i.register(t, "OTHER-abcdef", i.digest, i.manager, c) },
			"another manager":             func(c *bool) error { return i.register(t, "TOKEN-abcdef", i.digest, bytes.Repeat([]byte{0x33}, 32), c) },
			"another payload digest":      func(c *bool) error { return i.register(t, "TOKEN-abcdef", bytes.Repeat([]byte{3}, 32), i.manager, c) },
		} {
			called = false
			eoRefused(t, i.store, label, func() error { return try(&called) })
			require.False(t, called, label+": refused before native creation")
		}
		intent, manager, err := i.records.registeredToken([]byte("TOKEN-abcdef"))
		require.NoError(t, err)
		require.Equal(t, i.manager, manager)
		require.Equal(t, "CONSUMED", intent.status)
		_, _, err = i.records.registeredToken([]byte("OTHER-abcdef"))
		require.Error(t, err)
	})

	t.Run("restart", func(t *testing.T) {
		i := eoIntentNew(t)
		called := false
		require.NoError(t, i.register(t, "TOKEN-abcdef", i.digest, i.manager, &called))
		root, err := i.store.RootHash()
		require.NoError(t, err)
		require.NoError(t, i.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		i.records, err = newRegistrationRecords(i.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
		require.NoError(t, err)
		called = false
		eoRefused(t, i.store, "after restart", func() error { return i.register(t, "TOKEN-abcdef", i.digest, i.manager, &called) })
		require.False(t, called)
	})

	t.Run("rollback", func(t *testing.T) {
		i := eoIntentNew(t)
		root, _ := eoState(t, i.store)
		r, boundary := qualRegistrationOwner(t, i.store, 4)
		require.NoError(t, r.registerTokenForIntent(i.records, i.id, i.digest, i.manager, qualRegistrationCreator(t, "TOKEN-abcdef")))
		require.Equal(t, "CONSUMED", i.status(t))
		// The candidate is replaced before it commits.
		require.NoError(t, boundary.Abort())
		after, _ := eoState(t, i.store)
		require.Equal(t, root, after)
		require.Equal(t, "OPEN", i.status(t))
		called := false
		require.NoError(t, i.register(t, "OTHER-abcdef", i.digest, i.manager, &called), "exactly one later consumption")
		called = false
		eoRefused(t, i.store, "again after the later consumption", func() error {
			return i.register(t, "OTHER-abcdef", i.digest, i.manager, &called)
		})
		require.False(t, called)
		_, _, err := i.records.registeredToken([]byte("TOKEN-abcdef"))
		require.Error(t, err, "the rolled-back token has no association")
	})

	t.Run("twice in one block", func(t *testing.T) {
		i := eoIntentNew(t)
		r, boundary := qualRegistrationOwner(t, i.store, 4)
		require.NoError(t, r.registerTokenForIntent(i.records, i.id, i.digest, i.manager, qualRegistrationCreator(t, "TOKEN-abcdef")))
		called := false
		eoRefused(t, i.store, "the second in the same block", func() error {
			return r.registerTokenForIntent(i.records, i.id, i.digest, i.manager, func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
				called = true
				return nil, nil, nil
			})
		})
		require.False(t, called)
		_, _, err := boundary.Commit()
		require.NoError(t, err)
		require.Equal(t, "CONSUMED", i.status(t))
	})
}

// eoWithdrawn reports whether the decision's withdrawal tombstone holds its body.
func eoWithdrawn(t *testing.T, f *qualScopedFixture) []byte {
	t.Helper()
	return qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id()))
}

func eoScopedRebuild(t *testing.T, f *qualScopedFixture) {
	t.Helper()
	var err error
	f.boundary, err = NewRollbackContainment(f.store)
	require.NoError(t, err)
	f.records, err = newScopedAdmissionRecords(f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(),
		[]byte(qualFixtureDomain), scopedAdmissionLimits{4096, 100, 1 << 20, 100}, f.mandates, qualClockSource(f.clock, f.store))
	require.NoError(t, err)
}

func (f *qualScopedFixture) readmit() error {
	return f.records.admit(f.context, f.d, f.mandates.proof("ADMISSION", f.d.authority, qualScopedHash("ADMISSION", f.body())))
}

func TestQualExactlyOnceAdmissionWithdrawal(t *testing.T) {
	admitted := func(t *testing.T) *qualScopedFixture {
		f := qualScopedNew(t)
		f.enroll(t)
		f.admit(t)
		_, err := f.store.Commit()
		require.NoError(t, err)
		return f
	}

	t.Run("duplicate and unbound fields", func(t *testing.T) {
		f := admitted(t)
		require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
		tombstone := eoWithdrawn(t, f)
		require.Equal(t, f.body(), tombstone)
		_, err := f.store.Commit()
		require.NoError(t, err)
		eoUnchanged(t, f.store, "the same withdrawal again", func() error {
			return f.records.withdraw(f.context, f.d, f.withdrawProof())
		})
		// The same decision identity with a body field the identity does not
		// name: the decision held is the one withdrawn, and this is not it.
		changed := f.d
		changed.commitment = []byte("another commitment")
		body := qualRecordFrame(f.scope, changed.issuer, changed.version, changed.commitment, changed.authority,
			[]byte{0, 0, 0, 0, 0, 0, 0, 200})
		eoRefused(t, f.store, "another body under the same identity", func() error {
			return f.records.withdraw(f.context, changed, f.mandates.proof("WITHDRAW", f.d.authority,
				qualScopedHash("WITHDRAW", f.scope, f.id(), body, f.d.authority)))
		})
		eoRefused(t, f.store, "re-admission of the withdrawn decision", f.readmit)
		require.Equal(t, tombstone, eoWithdrawn(t, f))
		require.Error(t, f.checkDecision(f.context, f.d))
	})

	t.Run("restart", func(t *testing.T) {
		f := admitted(t)
		require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
		root, err := f.store.Commit()
		require.NoError(t, err)
		require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		eoScopedRebuild(t, f)
		eoUnchanged(t, f.store, "the same withdrawal after restart", func() error {
			return f.records.withdraw(f.context, f.d, f.withdrawProof())
		})
		eoRefused(t, f.store, "re-admission after restart", f.readmit)
	})

	t.Run("rollback", func(t *testing.T) {
		f := admitted(t)
		root, snapshot := eoState(t, f.store)
		require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
		require.NoError(t, f.store.RevertToSnapshot(snapshot))
		after, _ := eoState(t, f.store)
		require.Equal(t, root, after)
		require.Empty(t, eoWithdrawn(t, f))
		require.NoError(t, f.checkDecision(f.context, f.d), "the decision stands again")
		require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()), "exactly one later withdrawal")
		eoUnchanged(t, f.store, "again after the later withdrawal", func() error {
			return f.records.withdraw(f.context, f.d, f.withdrawProof())
		})
		eoRefused(t, f.store, "re-admission", f.readmit)
	})

	t.Run("twice in one block", func(t *testing.T) {
		f := admitted(t)
		require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
		eoUnchanged(t, f.store, "the second in the same block", func() error {
			return f.records.withdraw(f.context, f.d, f.withdrawProof())
		})
		_, err := f.store.Commit()
		require.NoError(t, err)
		require.Equal(t, f.body(), eoWithdrawn(t, f))
	})
}
