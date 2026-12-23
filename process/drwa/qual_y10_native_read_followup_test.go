package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The actual accounts adapter and system-account trie handle every read. The
// selected native read alone returns an unclassified local I/O fault after
// reaching the backing account; no error class or record value is stubbed.
type y10FollowupFaultAccounts struct {
	state.AccountsAdapter
	prefix []byte
	cause  error
	hits   int
}

func (a *y10FollowupFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &y10FollowupFaultUser{UserAccountHandler: account.(state.UserAccountHandler), parent: a}, nil
}

type y10FollowupFaultUser struct {
	state.UserAccountHandler
	parent *y10FollowupFaultAccounts
}

func (u *y10FollowupFaultUser) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, depth, err := u.UserAccountHandler.RetrieveValue(key)
	if err != nil || !bytes.HasPrefix(key, u.parent.prefix) {
		return value, depth, err
	}
	u.parent.hits++
	return nil, 0, u.parent.cause
}

func y10FollowupClass(t *testing.T, err, cause error, fault *y10FollowupFaultAccounts) {
	t.Helper()
	require.Equal(t, 1, fault.hits)
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY10SetupShardHostNativeAccountFaultClass(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[ceb.body.supplyOriginShard]
	setup := n.withSetup()
	host := &setupShardHost{setup: setup, token: []byte(sp238SToken), epoch: 1, cebHash: ceb.hash}
	supply, positions := sp238SSupplyRecord(ceb), sp238SPositionRecord(ceb)
	view := lifecycleReadView{token: []byte(sp238SToken), cebHash: ceb.hash, cebEpoch: 1,
		activation: "Active", lifecycle: "SETUP", closurePlan: ceb.body.closurePlan,
		supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType}
	root, journal := qualSP224State(t, n.store)
	cause := errors.New("setup initialized item account read unavailable")
	fault := &y10FollowupFaultAccounts{AccountsAdapter: n.store, cause: cause}
	setup.codec.state.accounts = fault
	y10FollowupClass(t, host.VerifyLocalSetupState(nil, view, supply, positions), cause, fault)
	after, j := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

func TestQualY10SetupShardSealViewNativeAccountFaultClass(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	binding := sp238SBinding(ceb, "SETUP_SEALED", "SETUP", "", ceb.commitment(t))
	root, journal := qualSP224State(t, n.store)
	cause := errors.New("setup seal item account read unavailable")
	fault := &y10FollowupFaultAccounts{AccountsAdapter: n.store, cause: cause}
	setup.codec.state.accounts = fault
	_, err := setup.sealView([]byte(sp238SToken), 1, binding)
	y10FollowupClass(t, err, cause, fault)
	after, j := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

func TestQualY10ConvergenceHostItemNativeAccountFaultClass(t *testing.T) {
	w := sp223New(t, sp223Ample())
	root, journal := qualSP224State(t, w.store)
	cause := errors.New("convergence receipt account read unavailable")
	fault := &y10FollowupFaultAccounts{AccountsAdapter: w.store, cause: cause}
	w.host.args.Records.state.accounts = fault
	_, _, err := w.host.item([]byte(convergenceReceiptPrefix))
	y10FollowupClass(t, err, cause, fault)
	after, j := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

func TestQualY10ConvergenceEntitlementNativeAccountFaultClass(t *testing.T) {
	w := sp223New(t, sp223Ample())
	tr := w.transition(ConvergenceFamilyContinuation, "cancellation-fence", 201, true)
	binding := w.binding(tr)
	root, journal := qualSP224State(t, w.store)
	cause := errors.New("convergence entitlement account read unavailable")
	fault := &y10FollowupFaultAccounts{AccountsAdapter: w.store, prefix: []byte(convergenceEntitlementPrefix), cause: cause}
	w.host.args.Records.state.accounts = fault
	_, _, _, err := w.host.admissionPlan(binding, 500)
	y10FollowupClass(t, err, cause, fault)
	after, j := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

func TestQualY10ConvergenceAckNativeAccountFaultClass(t *testing.T) {
	w := sp223New(t, sp223Ample())
	tr := w.transition(ConvergenceFamilyRoot, "ROOT_CURRENT_ACK", 202, true)
	binding := w.binding(tr)
	root, journal := qualSP224State(t, w.store)
	cause := errors.New("convergence acknowledgement account read unavailable")
	fault := &y10FollowupFaultAccounts{AccountsAdapter: w.store, prefix: []byte(convergenceAckPrefix), cause: cause}
	w.host.args.Records.state.accounts = fault
	writer, err := NewConvergenceAckWriter(w.host.args.Records, 1)
	require.NoError(t, err)
	y10FollowupClass(t, writer.Acknowledge(binding), cause, fault)
	after, j := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, j)
}

func TestQualY10NativeReadFollowupMalformedContentStaysDeterministic(t *testing.T) {
	t.Run("committed setup item", func(t *testing.T) {
		_, ceb, shards := sp238SShards(t, "preserve-and-close")
		n := shards[ceb.body.supplyOriginShard]
		setup := n.withSetup()
		host := &setupShardHost{setup: setup, token: []byte(sp238SToken), epoch: 1, cebHash: ceb.hash}
		supply, positions := sp238SSupplyRecord(ceb), sp238SPositionRecord(ceb)
		view := lifecycleReadView{token: []byte(sp238SToken), cebHash: ceb.hash, cebEpoch: 1,
			activation: "Active", lifecycle: "SETUP", closurePlan: ceb.body.closurePlan,
			supplyOrigin: ceb.body.supplyOrigin, supplyOriginShard: ceb.body.supplyOriginShard, tokenType: ceb.body.tokenType}
		n.put(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken), []byte("malformed committed setup item"))
		root, journal := qualSP224State(t, n.store)
		err := host.VerifyLocalSetupState(nil, view, supply, positions)
		require.ErrorIs(t, err, errSetupLocalState)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		after, j := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	})
	t.Run("committed activation parent", func(t *testing.T) {
		_, ceb, shards := sp238SShards(t, "preserve-and-close")
		n := shards[0]
		setup := n.withSetup()
		binding := sp238SBinding(ceb, "SETUP_SEALED", "SETUP", "", ceb.commitment(t))
		n.put(append([]byte(registrationActivationPrefix), []byte(sp238SToken)...), []byte("malformed committed activation"))
		root, journal := qualSP224State(t, n.store)
		_, err := setup.sealView([]byte(sp238SToken), 1, binding)
		require.Error(t, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		after, j := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	})
	t.Run("malformed convergence binding", func(t *testing.T) {
		w := sp223New(t, sp223Ample())
		root, journal := qualSP224State(t, w.store)
		_, _, _, err := w.host.admissionPlan([]byte("malformed binding"), 500)
		require.Error(t, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		after, j := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	})
	t.Run("missing acknowledgement binding", func(t *testing.T) {
		w := sp223New(t, sp223Ample())
		writer, err := NewConvergenceAckWriter(w.host.args.Records, 1)
		require.NoError(t, err)
		root, journal := qualSP224State(t, w.store)
		err = writer.Acknowledge(nil)
		require.ErrorIs(t, err, errConvergence)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.NotErrorIs(t, err, vm.ErrDRWAExecution)
		after, j := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, j)
	})
}
