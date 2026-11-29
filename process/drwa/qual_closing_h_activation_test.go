package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingUnreadableAccounts is the real account store, except that reading
// any account fails (account set), or reading one data key of an account
// fails (key and value set). Nothing else is changed.
type closingUnreadableAccounts struct {
	state.AccountsAdapter
	account, value error
	key            []byte
}

func (a *closingUnreadableAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if a.account != nil {
		return nil, a.account
	}
	found, err := a.AccountsAdapter.GetExistingAccount(address)
	user, ok := found.(state.UserAccountHandler)
	if err != nil || !ok {
		return found, err
	}
	return &closingUnreadableUser{UserAccountHandler: user, owner: a}, nil
}

type closingUnreadableUser struct {
	state.UserAccountHandler
	owner *closingUnreadableAccounts
}

func (u *closingUnreadableUser) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, u.owner.key) {
		return nil, 0, u.owner.value
	}
	return u.UserAccountHandler.RetrieveValue(key)
}

// Activation from the bootstrap readiness phase, in the world of
// TestQualDRWARegistrationBootstrapPhaseBinding: a registered token whose
// readiness phase is pending. Every request that is not exactly that phase
// with its inputs is refused and leaves the store as it was; the phase must
// be acknowledged by every shard; then the exact request activates.
func TestQualClosingActivationFromReadinessRefusesWrongRequests(t *testing.T) {
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	t.Cleanup(f.end)
	phase := qualConvergenceNew(t, 3)
	phase.store, phase.host.store = f.store, f.store
	h := blake2b.NewBlake2b()
	var err error
	phase.records, err = newConvergenceRecords(f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, h, 4096, 3, phase.host)
	require.NoError(t, err)
	qualBootstrapReadinessPhase(phase, f.owner, f.body.networkDomain, f.verify.body, nil)
	f.owner, err = f.owner.withConvergence(phase.records, func([]byte) (convergenceTransition, error) { return phase.tr, nil })
	require.NoError(t, err)
	prior := f.admit
	f.admit, err = f.owner.WithRegistrationAdmission(prior.source, prior.domain, prior.enableEpoch, prior.limits, prior.verifier, f.proofs)
	require.NoError(t, err)
	require.NoError(t, f.register(t, qualRegistrationCreator(t, "TOKEN-abcdef")))
	x := qualActivationAfterRegistration(t, f)
	phase.records, err = newConvergenceRecords(f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, h, 4096, 3, phase.host)
	require.NoError(t, err)
	ctx, err := f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	certificates := []byte("synthetic-complete-activation-proof")
	activationKey := registrationActivationPrefix + string(phase.tr.token)
	before := bytes.Clone(qualRegistryValue(t, f.store, activationKey))

	attempt := func(readiness *convergenceRecords, tr convergenceTransition, genesis, proof []byte) error {
		return f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, activationErr := x.a.activateFromReadinessOwned(operation, ctx, readiness, tr, genesis, proof)
			if activationErr != nil {
				require.Nil(t, out)
				return nil, activationErr
			}
			require.NotNil(t, out)
			return []*vmcommon.VMOutput{out}, nil
		})
	}
	refused := func(label string, readiness *convergenceRecords, tr convergenceTransition, genesis, proof []byte) {
		t.Helper()
		root, rootErr := f.store.RootHash()
		require.NoError(t, rootErr)
		require.Error(t, attempt(readiness, tr, genesis, proof), label)
		after, rootErr := f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, label)
		require.Equal(t, before, qualRegistryValue(t, f.store, activationKey), label)
	}

	// One acknowledgement is still missing.
	for _, shard := range phase.tr.shards[:2] {
		require.NoError(t, phase.ack(shard))
	}
	refused("the phase is not acknowledged by every shard", phase.records, phase.tr, x.genesis, certificates)
	require.NoError(t, phase.ack(phase.tr.shards[2]))

	refused("no readiness records", nil, phase.tr, x.genesis, certificates)
	otherStore := qualRegistrationStore(t, 0)
	otherBoundary, err := NewRollbackContainment(otherStore)
	require.NoError(t, err)
	foreign, err := newConvergenceRecords(otherStore, otherBoundary, &marshal.GogoProtoMarshalizer{}, h, 4096, 3, phase.host)
	require.NoError(t, err)
	refused("readiness records of another store and containment owner", foreign, phase.tr, x.genesis, certificates)
	otherToken := phase.tr
	otherToken.token = []byte("OTHER-abcdef")
	refused("a transition of another token", phase.records, otherToken, x.genesis, certificates)
	otherVersion := phase.tr
	otherVersion.version++
	refused("a transition of another version", phase.records, otherVersion, x.genesis, certificates)
	refused("no genesis CEB", phase.records, phase.tr, nil, certificates)
	refused("no certificates", phase.records, phase.tr, x.genesis, nil)
	refused("certificates over the record bound", phase.records, phase.tr, x.genesis, bytes.Repeat([]byte{1}, 5000))
	require.ErrorIs(t, func() error {
		_, e := (*activationRecords)(nil).activateFromReadinessOwned(nil, ctx, phase.records, phase.tr, x.genesis, certificates)
		return e
	}(), errActivationRecord)

	// The adapter of this one phase answers only for its own binding and a
	// commitment of the hasher's size.
	adapter := &activationReadinessHost{convergenceHost: phase.host, activation: x.a, context: ctx, binding: bytes.Clone(phase.binding),
		token: bytes.Clone(phase.tr.token), intentID: bytes.Clone(phase.tr.action), genesis: x.genesis, certificates: certificates}
	commitment := h.Compute("commitment")
	otherBinding := append(bytes.Clone(phase.binding), 1)
	require.ErrorIs(t, adapter.VerifyParent(otherBinding, commitment), errActivationRecord)
	require.ErrorIs(t, adapter.VerifyParent(phase.binding, commitment[:31]), errActivationRecord)
	_, err = adapter.Complete(otherBinding, commitment)
	require.ErrorIs(t, err, errActivationRecord)
	_, err = adapter.Complete(phase.binding, commitment[:31])
	require.ErrorIs(t, err, errActivationRecord)
	require.Equal(t, before, qualRegistryValue(t, f.store, activationKey))

	// A store that cannot be read gives no verdict on the parent: the read's
	// own error comes back, first for the system account, then for the
	// token's activation record in it.
	unreadable := errors.New("the store cannot be read")
	inner := f.store.AccountsAdapter
	f.store.AccountsAdapter = &closingUnreadableAccounts{AccountsAdapter: inner, account: unreadable}
	require.Equal(t, unreadable, adapter.VerifyParent(phase.binding, commitment))
	f.store.AccountsAdapter = &closingUnreadableAccounts{AccountsAdapter: inner, key: []byte(activationKey), value: unreadable}
	require.Equal(t, unreadable, adapter.VerifyParent(phase.binding, commitment))
	f.store.AccountsAdapter = inner
	require.Equal(t, before, qualRegistryValue(t, f.store, activationKey))

	// After every refusal the exact request activates.
	require.NoError(t, attempt(phase.records, phase.tr, x.genesis, certificates))
	_, completed := phase.expected("COMPLETE", 0, 1, 2)
	require.Equal(t, qualRecordFrame(phase.tr.token, f.owner.id, []byte("Active"), completed), qualRegistryValue(t, f.store, activationKey))
	// The same request again is a repeat of a completed phase: no error, no
	// second output, nothing written.
	rootOnce, err := f.store.RootHash()
	require.NoError(t, err)
	journalOnce, outputsOnce := f.store.JournalLen(), len(f.boundary.outputs)
	require.NoError(t, f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, activationErr := x.a.activateFromReadinessOwned(operation, ctx, phase.records, phase.tr, x.genesis, certificates)
		require.Nil(t, out, "a repeat emits no output")
		return nil, activationErr
	}))
	rootTwice, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootOnce, rootTwice)
	require.Equal(t, journalOnce, f.store.JournalLen())
	require.Len(t, f.boundary.outputs, outputsOnce)

	// DEFECTS item 35: the parent's commitment of another length. With the
	// Active record now holding the completed commitment, the adapter
	// verifies the parent for exactly that commitment and refuses the same
	// commitment cut short, extended, doubled, reduced to one byte or empty
	// (activationRecords.go L134: the length check, then the equality with
	// the stored record's field), and another commitment of the right
	// length; nothing is written.
	require.NoError(t, adapter.VerifyParent(phase.binding, completed))
	for label, other := range sp223HOtherLengths(completed) {
		require.ErrorIs(t, adapter.VerifyParent(phase.binding, other), errActivationRecord, label)
	}
	require.ErrorIs(t, adapter.VerifyParent(phase.binding, h.Compute("another commitment")), errActivationRecord)
	require.Equal(t, journalOnce, f.store.JournalLen())
	rootThrice, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, rootOnce, rootThrice)
}
