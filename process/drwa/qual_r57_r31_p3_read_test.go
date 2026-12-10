package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Passive test-only read counter: every read is performed by the original
// account adapter. It cannot provide evidence or approve an operation.
type r57P3ReadCounter struct {
	state.AccountsAdapter
	reads int
}

func (r *r57P3ReadCounter) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if string(address) == string(core.SystemAccountAddress) {
		r.reads++
	}
	return r.AccountsAdapter.GetExistingAccount(address)
}

func TestQualR57R31P3UnavailableReadCoordinates(t *testing.T) {
	w := claudeF09P3NewWorld(t, nil, nil)
	root, journal := qualSP224State(t, w.store)
	otherSetup, err := NewSetupShard(w.setup.args)
	require.NoError(t, err)
	counter := &r57P3ReadCounter{AccountsAdapter: w.gate.codec.state.accounts}
	w.gate.codec.state.accounts = counter
	defer func() { w.gate.codec.state.accounts = counter.AccountsAdapter }()
	owner := &nativeInitialSupplyActionPolicy{ingress: w.ingress}
	body, _ := claudeF09P3Action(w, 20)
	bound := &nativeInitialSupplyBoundAction{owner: owner, body: body, digest: w.ceb.hash}

	t.Run("foreign current component", func(t *testing.T) {
		// No actual native-current supplier is installed. The mismatched
		// detached coordinate must be rejected before account lookup.
		w.admission.nativeCurrent = &holderNativeCurrentControl{setup: otherSetup}
		defer func() { w.admission.nativeCurrent = nil }()
		counter.reads = 0
		facts, err := owner.nativeFacts(&HeaderTimeContext{}, w.view())
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
		require.Zero(t, counter.reads)
	})

	t.Run("missing header", func(t *testing.T) {
		w.admission.nativeCurrent = &holderNativeCurrentControl{setup: w.setup}
		defer func() { w.admission.nativeCurrent = nil }()
		counter.reads = 0
		require.True(t, bound.matchesView(w.view()))
		policy, err := bound.ReadSupplyAction(nil, w.view(), bound.digest)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, supplyActionPolicy{}, policy)
		require.Zero(t, counter.reads)
	})

	t.Run("unavailable current token", func(t *testing.T) {
		w.admission.nativeCurrent = &holderNativeCurrentControl{setup: w.setup}
		defer func() { w.admission.nativeCurrent = nil }()
		counter.reads = 0
		view := w.view()
		view.token = []byte("OTHER-abcdef")
		facts, err := owner.nativeFacts(&HeaderTimeContext{}, view)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, nativeInitialSupplyActionFacts{}, facts)
		require.Positive(t, counter.reads)
	})
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
