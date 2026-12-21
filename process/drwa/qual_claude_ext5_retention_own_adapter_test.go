package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// qualExt5Adapter moves the journal of the adapter it wraps on every
// observation once armed.
type qualExt5Adapter struct {
	state.AccountsAdapter
	armed bool
	moved int
}

func (a *qualExt5Adapter) JournalLen() int {
	if a.armed {
		a.moved++
	}
	return a.AccountsAdapter.JournalLen() + a.moved
}

func qualExt5RetentionWorld(t *testing.T) (*registrySettlementWorld, []byte, state.AccountsAdapter) {
	w := qualT4World(t)
	root := qualT4Commit(t, w, qualT4PendingMember([]byte("TOKEN-abcdef")))
	own, err := NewRetentionReadAccounts(w.imp.args.Accounts, ArgsRetentionReadAccounts{
		Marshaller: w.imp.args.Marshaller, Hasher: w.imp.args.Hasher,
		EnableEpochs: w.imp.args.RecipientProofFlags, AddressConverter: testscommon.NewPubkeyConverterMock(32),
	})
	require.NoError(t, err)
	return w, root, own
}

// EXT-5 guard class: with its own adapter the registry retention read is
// unaffected by writes to the live adapter, and returns the same origins.
func TestQualClaudeExt5RetentionReadOwnAdapterIgnoresLiveWrites(t *testing.T) {
	w, root, own := qualExt5RetentionWorld(t)
	live := &qualExt5Adapter{AccountsAdapter: w.imp.args.Accounts, armed: true}
	w.imp.args.Accounts = live
	refused, err := w.registry.settlement.retentionOriginReader()(root)
	// Round 57: the guard's context change of this node's adapter keeps its
	// node-local class (vm.DRWAContextChanged), never the content refusal.
	requireR57ContextChanged(t, err, "control: on the live adapter the guard sees the executor's writes (095c1e2 behaviour)")
	require.Nil(t, refused)

	w.imp.args.RetentionAccounts = own
	got, err := w.registry.settlement.retentionOriginReader()(root)
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{string(qualT4Origin()): {}}, got)
	_, err = w.registry.settlement.retentionLastUseReader()(root)
	require.NoError(t, err)
}

// The guard still proves the read left the reader's own adapter unchanged:
// a read during which that adapter changes is refused.
func TestQualClaudeExt5RetentionReadGuardStillChecksOwnAdapter(t *testing.T) {
	w, root, own := qualExt5RetentionWorld(t)
	mutated := &qualExt5Adapter{AccountsAdapter: own, armed: true}
	w.imp.args.RetentionAccounts = mutated
	got, err := w.registry.settlement.retentionOriginReader()(root)
	requireR57ContextChanged(t, err)
	require.Nil(t, got)
	_, err = w.registry.settlement.retentionLastUseReader()(root)
	requireR57ContextChanged(t, err)
}

// requireR57ContextChanged: the node-local class of a repeat check that
// failed in the same invocation, with its cause kept.
func requireR57ContextChanged(t *testing.T, err error, msgAndArgs ...interface{}) {
	t.Helper()
	require.Error(t, err, msgAndArgs...)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), msgAndArgs...)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, msgAndArgs...)
	require.ErrorContains(t, err, "DRWA execution context changed", msgAndArgs...)
	require.NotErrorIs(t, err, ErrInvalidRegistryDelta, msgAndArgs...)
}

func TestQualClaudeExt5RetentionReadAccountsConstruction(t *testing.T) {
	w, _, own := qualExt5RetentionWorld(t)
	liveRoot, err := w.imp.args.Accounts.RootHash()
	require.NoError(t, err)
	ownRoot, err := own.RootHash()
	require.NoError(t, err)
	require.Equal(t, liveRoot, ownRoot)
	require.Zero(t, own.JournalLen())
	require.NotSame(t, w.imp.args.Accounts, own)
	_, err = NewRetentionReadAccounts(nil, ArgsRetentionReadAccounts{})
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = NewRetentionReadAccounts(w.imp.args.Accounts, ArgsRetentionReadAccounts{Marshaller: w.imp.args.Marshaller,
		Hasher: w.imp.args.Hasher, EnableEpochs: w.imp.args.RecipientProofFlags})
	require.ErrorIs(t, err, ErrFinalityImport, "no address converter")
}
