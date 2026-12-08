package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). The pending world is
// a labelled synthetic native execution with one observed fresh application.

// claudeRegackAccountUnavailable is a synthetic account service whose system
// account read fails.
type claudeRegackAccountUnavailable struct {
	state.AccountsAdapter
	fault error
}

func (a *claudeRegackAccountUnavailable) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	return nil, a.fault
}

func TestQualClaudeRegackSyntheticHoldPendingItemRefusals(t *testing.T) {
	w := newClaudeRegackPendingWorld(t)
	c := w.app()
	item := c.items[0]
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	require.Positive(t, journal)
	hold := func(it registrationFreshApplication, r []byte) error {
		return c.holdPendingItem(w.next, w.nextHash, w.nextRaw, r, it)
	}
	unchanged := func(name string) {
		t.Helper()
		require.Nil(t, w.observer.selected, name)
		after, e := w.store.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after, name)
		require.Equal(t, journal, w.store.JournalLen(), name)
	}
	fault := errors.New("synthetic fault")

	// The item names another effect, a malformed effect, or its key differs.
	wrong := item
	wrong.effectID = item.effectID[:len(item.effectID)-1]
	require.ErrorIs(t, hold(wrong, root), ErrRegistrationAckUnavailable)
	wrong = item
	wrong.key = append(bytes.Clone(item.key), 0)
	require.ErrorIs(t, hold(wrong, root), ErrRegistrationAckUnavailable)
	// The observed value does not decode, or decodes to another effect.
	wrong = item
	wrong.value = []byte("synthetic undecodable value")
	require.ErrorIs(t, hold(wrong, root), ErrRegistrationAckUnavailable)
	wrong = item
	wrong.effectID = w.ids[0]
	require.ErrorIs(t, hold(wrong, root), ErrRegistrationAckUnavailable)
	unchanged("item identity")

	// The current pending value differs from the observed one: a trailing
	// byte, and a well-formed envelope of the same effect with another LEG id.
	other := item
	other.value = append(bytes.Clone(item.value), 0)
	require.ErrorIs(t, hold(other, root), ErrRegistrationAckUnavailable)
	carrier, _, err := c.destination.appliedLegKey(item.effectID)
	require.NoError(t, err)
	envelope, err := carrier.decode(item.value)
	require.NoError(t, err)
	envelope.legID = bytes.Repeat([]byte{0x6c}, len(envelope.legID))
	reencoded, err := carrier.encode(envelope)
	require.NoError(t, err)
	require.NotEqual(t, item.value, reencoded)
	other = item
	other.value = reencoded
	require.ErrorIs(t, hold(other, root), ErrRegistrationAckUnavailable)
	unchanged("value")

	// The pending applied item cannot be read.
	accounts := c.destination.codec.state.accounts
	c.destination.codec.state.accounts = &claudeRegackAccountUnavailable{AccountsAdapter: w.store, fault: fault}
	require.ErrorIs(t, hold(item, root), fault)
	c.destination.codec.state.accounts = accounts
	unchanged("read")

	// The proof reader cannot be built.
	depth := w.owner.args.RecipientProofTrieDepth
	w.owner.args.RecipientProofTrieDepth = 0
	require.Error(t, hold(item, root))
	w.owner.args.RecipientProofTrieDepth = depth
	unchanged("reader")

	// A synthetic recipient-proof flag handler that does not define the
	// native data-trie leaf validation flag: the native account reader cannot be built for
	// the authenticated read.
	flags := w.owner.args.RecipientProofFlags
	partialFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	partialFlags.IsFlagDefinedCalled = func(flag core.EnableEpochFlag) bool { return flag != common.FixDataTrieLeafValidationFlag }
	w.owner.args.RecipientProofFlags = partialFlags
	require.ErrorIs(t, hold(item, root), ErrRegistrationAckUnavailable)
	w.owner.args.RecipientProofFlags = flags
	unchanged("flags")

	// The pending path root is not the selected root.
	require.ErrorIs(t, hold(item, bytes.Repeat([]byte{5}, len(root))), ErrRegistrationAckUnavailable)
	unchanged("root")

	// The journal reference read fails, or holds a conflicting outcome.
	w.observer.refsErr = fault
	require.ErrorIs(t, hold(item, root), fault)
	w.observer.refsErr = nil
	e, err := (&adminCarrier{codec: c.destination.codec, domain: c.destination.args.Domain()}).decode(item.value)
	require.NoError(t, err)
	w.observer.refs = []RegistrationAckReferenceSnapshot{{Consumer: bytes.Clone(e.legID), Outcome: bytes.Repeat([]byte{3}, 32)}}
	require.ErrorIs(t, hold(item, root), ErrRegistrationAckUnavailable)
	w.observer.refs = nil
	unchanged("references")

	// Authorization is lost before retention.
	authorize := c.authorize
	c.authorize = func() error { return fault }
	require.ErrorIs(t, hold(item, root), ErrRegistrationAckUnavailable)
	c.authorize = authorize
	unchanged("authorization")

	// Retention fails.
	w.observer.retainErr = fault
	require.ErrorIs(t, hold(item, root), fault)
	w.observer.retainErr = nil
	unchanged("retention")

	// After rollback of the pending write there is nothing to hold.
	require.NoError(t, w.store.RevertToSnapshot(0))
	require.NoError(t, hold(item, root))
	require.Nil(t, w.observer.selected)
}

func TestQualClaudeRegackSyntheticPrepareAndCommitRefusals(t *testing.T) {
	w := newClaudeRegackPendingWorld(t)
	c := w.app()
	fault := errors.New("synthetic fault")

	// A header whose encoding is not the executing hash.
	moved := *w.next
	moved.Nonce++
	require.ErrorIs(t, c.prepare(&moved, w.nextHash), ErrRegistrationAckUnavailable)
	require.False(t, c.prepared)
	// A previously selected pending root that is not the current root.
	c.pendingRoot = bytes.Repeat([]byte{4}, w.owner.args.Hasher.Size())
	require.ErrorIs(t, c.prepare(w.next, w.nextHash), ErrRegistrationAckUnavailable)
	c.pendingRoot = nil
	// Authorization is lost after the hold.
	calls := 0
	authorize := c.authorize
	c.authorize = func() error {
		calls++
		if calls > 2 {
			return fault
		}
		return nil
	}
	require.ErrorIs(t, c.prepare(w.next, w.nextHash), ErrRegistrationAckUnavailable)
	require.Equal(t, 3, calls)
	require.False(t, c.prepared)
	c.authorize = authorize

	require.NoError(t, c.prepare(w.next, w.nextHash))
	require.True(t, c.prepared)
	laterRoot, err := w.store.Commit()
	require.NoError(t, err)
	require.NoError(t, w.registry.Committed())

	// commit refuses a header that does not encode to the executing hash,
	// and a pending root that is not the committed root.
	require.ErrorIs(t, c.commit(&moved, w.nextHash), ErrRegistrationAckUnavailable)
	selected := c.pendingRoot
	c.pendingRoot = bytes.Repeat([]byte{4}, len(selected))
	require.ErrorIs(t, c.commit(w.next, w.nextHash), ErrRegistrationAckUnavailable)
	c.pendingRoot = selected
	require.NoError(t, c.commit(w.next, w.nextHash))
	require.Equal(t, laterRoot, selected)
	// A failed execution refuses commit.
	c.failed = true
	require.ErrorIs(t, c.commit(w.next, w.nextHash), ErrRegistrationAckUnavailable)
	c.failed = false
	var nilHeader *block.HeaderV3
	require.ErrorIs(t, c.commit(nilHeader, w.nextHash), ErrRegistrationAckUnavailable)
}
