package drwa

import (
	"errors"
	"syscall"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The admin inventory scan reads the native main trie at the store's own
// root. Pending native work of that read is returned as it is: it is never
// flattened into the admin-state refusal or into a local record fault, and
// nothing is written. A missing trie node and any other read failure are
// this node's local record fault: block-failing, with the admin-state
// refusal and the cause both kept.
func TestC18R58AdminInventoryRootReadKeepsPendingAndLocalCause(t *testing.T) {
	token := []byte(sp238SToken)
	ceb := sp238NewCEB(t, string(token), 1, "preserve-and-close", func(b *cebBody) {
		b.tokenType = uint32(core.Fungible)
		b.supplyOrigin, b.supplyOriginShard = sp232Holder(1, 0x61), 1
		b.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{core.ESDTRoleLocalMint: {b.supplyOrigin}}, core.ESDTRoleLocalMint)
	})
	n := sp238SShard(t, 0, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("ready"))))
	setup := n.withSetup()
	sp238Put(t, n.store, shardMemberKey(token), []byte{1})
	sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
	_, err := n.store.Commit()
	require.NoError(t, err)
	inventory, err := NewNativeSetupAdminInventory(setup, 32, 1<<20)
	require.NoError(t, err)
	require.NoError(t, inventory.Verify(token, 1, ceb.hash))

	verifyWith := func(cause error) error {
		initial, journal := qualSP224State(t, n.store)
		fault := &c18RootHashFault{AccountsAdapter: n.store, failAt: 1, cause: cause}
		old, oldCodec := setup.args.Accounts, setup.codec.state.accounts
		setup.args.Accounts, setup.codec.state.accounts = fault, fault
		got := inventory.Verify(token, 1, ceb.hash)
		setup.args.Accounts, setup.codec.state.accounts = old, oldCodec
		require.Equal(t, 1, fault.calls, "the scan stops at its first root read")
		after, afterJ := qualSP224State(t, n.store)
		require.Equal(t, initial, after)
		require.Equal(t, journal, afterJ)
		return got
	}

	pendingCause := errors.New("TEST ONLY admin inventory root still applying")
	pending := vm.DRWAWorkPending(pendingCause)
	got := verifyWith(pending)
	require.Same(t, pending, got, "pending work is returned unchanged")
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
	require.ErrorIs(t, got, pendingCause)
	require.NotErrorIs(t, got, ErrSetupAdminState)

	got = verifyWith(r57Missing())
	requireR57NodeLocal(t, got)
	require.ErrorIs(t, got, ErrSetupAdminState)
	require.ErrorIs(t, got, vm.ErrDRWAExecution)
	require.ErrorContains(t, got, "setup admin inventory root")

	plain := errors.New("TEST ONLY admin inventory root read refused")
	got = verifyWith(plain)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	require.ErrorIs(t, got, ErrSetupAdminState)
	require.ErrorIs(t, got, plain)

	require.NoError(t, inventory.Verify(token, 1, ceb.hash), "the native state still verifies after every fault")
}

// The terminal verification reads the actual metachain header of the
// selected result. Pending native work of that read keeps its class and
// cause (it is never the public ACK refusal nor a local record fault); a
// missing trie node is this node's fault, block-failing, cause kept.
func TestC18R58RegistrationTerminalNativeReadKeepsPendingAndStoreClass(t *testing.T) {
	w := newClaudeRegackWorld(t)
	x := w.terminal(t)
	require.NoError(t, w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual))

	cause := errors.New("TEST ONLY terminal metachain header still applying")
	w.source.failure = vm.DRWAWorkPending(cause)
	err := w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.ErrorIs(t, err, cause)
	require.NotErrorIs(t, err, ErrRegistrationAckUnavailable)

	w.source.failure = r57Missing()
	err = w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual)
	requireR57NodeLocal(t, err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)

	w.source.failure = nil
	require.NoError(t, w.app().verifyCurrentTerminal(x.before, x.bRaw, x.ref, x.actual))
}

// The registration local source maps every failed operating-system read of
// its release, process and socket inputs through one helper. Its contract:
// pending work keeps its class unchanged; a cause that already carries store
// evidence is marked block-failing and kept; any other cause (every errno)
// is this node's local record fault carrying both the ACK refusal and the
// cause. The operating-system sites produce only the last kind (see the
// errno case, which is the exact error a closed descriptor gives), so the
// first two are exercised at the helper.
func TestC18R58RegistrationLocalReadFaultClasses(t *testing.T) {
	pendingCause := errors.New("TEST ONLY local source read still applying")
	pending := vm.DRWAWorkPending(pendingCause)
	got := registrationLocalReadFault("registration source record", pending)
	require.Same(t, pending, got)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(got))
	require.NotErrorIs(t, got, ErrRegistrationAckUnavailable)

	closing := errors.Join(errors.New("registration source read"), core.ErrContextClosing)
	got = registrationLocalReadFault("registration source record", closing)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got))
	require.ErrorIs(t, got, vm.ErrDRWAExecution)
	require.ErrorIs(t, got, core.ErrContextClosing)
	require.NotErrorIs(t, got, ErrRegistrationAckUnavailable, "a marked store cause is kept, not replaced by the refusal")

	got = registrationLocalReadFault("registration source record", r57Missing())
	requireR57NodeLocal(t, got)

	_, err := registrationSourceStat(-1)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.ErrorIs(t, err, syscall.EBADF)
	require.ErrorContains(t, err, "registration source stat")
}
