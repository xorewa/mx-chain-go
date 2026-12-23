package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type y09OriginalSelector struct{}

func (*y09OriginalSelector) NamesOriginalToken(*transaction.Transaction) bool    { return false }
func (*y09OriginalSelector) RegulatedOriginalCall(*transaction.Transaction) bool { return false }

func TestQualY09NativeCarrierClassifierViews(t *testing.T) {
	inner := &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.MoveBalance, process.SCInvoking, false
		},
	}
	other := &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.SCInvoking, process.MoveBalance, true
		},
	}
	wrapped, err := NewNativeCarrierTxTypes(inner, nativeBuiltins.NewBuiltInFunctionContainer())
	require.NoError(t, err)
	owner := wrapped.(*nativeCarrierTxTypes)
	require.ErrorIs(t, (*nativeCarrierTxTypes)(nil).BindNativeOriginals(nil), ErrInvalidRegistryDelta)
	require.ErrorIs(t, owner.BindNativeOriginals(nil), ErrInvalidRegistryDelta)
	require.Nil(t, (*nativeCarrierTxTypes)(nil).StateFree())
	require.ErrorIs(t, func() error { _, e := (*nativeCarrierTxTypes)(nil).WithInner(other); return e }(), ErrInvalidRegistryDelta)
	require.ErrorIs(t, func() error { _, e := owner.WithInner(nil); return e }(), ErrInvalidRegistryDelta)

	stateFree := owner.StateFree().(*nativeCarrierTxTypes)
	require.True(t, stateFree.stateFree)
	require.Same(t, owner.originals, stateFree.originals)
	api, err := stateFree.WithInner(other)
	require.NoError(t, err)
	apiView := api.(*nativeCarrierTxTypes)
	require.True(t, apiView.stateFree)
	require.Same(t, owner.originals, apiView.originals)
	selector := &y09OriginalSelector{}
	require.NoError(t, owner.BindNativeOriginals(selector))
	require.ErrorIs(t, owner.BindNativeOriginals(selector), ErrInvalidRegistryDelta, "the selector is installed once")
	require.Same(t, selector, apiView.originals.get())
	// The API view uses its own ordinary classifier, while the gas view
	// retains the execution view's answer for an ordinary transaction.
	tx := &transaction.Transaction{Data: []byte("ordinary")}
	a, b, relayed := apiView.ComputeTransactionType(tx)
	require.Equal(t, process.SCInvoking, a)
	require.Equal(t, process.MoveBalance, b)
	require.True(t, relayed)
	a, b, relayed = stateFree.ComputeTransactionType(tx)
	require.Equal(t, process.MoveBalance, a)
	require.Equal(t, process.SCInvoking, b)
	require.False(t, relayed)
}

type y09RetentionLiveView struct {
	state.AccountsAdapter
	root    []byte
	rootErr error
	trie    common.Trie
	trieErr error
	force   bool
}

func (v *y09RetentionLiveView) RootHash() ([]byte, error) {
	if v.rootErr != nil {
		return nil, v.rootErr
	}
	return v.root, nil
}

func (v *y09RetentionLiveView) GetTrie(root []byte) (common.Trie, error) {
	if v.force {
		return v.trie, v.trieErr
	}
	return v.AccountsAdapter.GetTrie(root)
}

type y09RetentionBadRootTrie struct {
	common.Trie
	err error
}

func (t *y09RetentionBadRootTrie) RootHash() ([]byte, error) { return nil, t.err }

func TestQualY09RetentionAccountsRefusesFaultyRootAndTrie(t *testing.T) {
	w, root, _ := qualExt5RetentionWorld(t)
	args := ArgsRetentionReadAccounts{Marshaller: w.imp.args.Marshaller, Hasher: w.imp.args.Hasher,
		EnableEpochs: w.imp.args.RecipientProofFlags, AddressConverter: testscommon.NewPubkeyConverterMock(32)}
	live := &y09RetentionLiveView{AccountsAdapter: w.imp.args.Accounts, root: root}
	rootFailure := errors.New("live root read failed")
	live.rootErr = rootFailure
	_, err := NewRetentionReadAccounts(live, args)
	require.ErrorIs(t, err, rootFailure)
	live.rootErr = nil
	live.force = true
	live.trieErr = errors.New("historical trie open failed")
	_, err = NewRetentionReadAccounts(live, args)
	require.ErrorIs(t, err, live.trieErr)
	live.trieErr = nil
	_, err = NewRetentionReadAccounts(live, args)
	require.ErrorIs(t, err, ErrFinalityImport)
	main, err := live.AccountsAdapter.GetTrie(root)
	require.NoError(t, err)
	live.trie = &y09RetentionBadRootTrie{Trie: main, err: vm.DRWALocalRecordFault("opened root", errors.New("opened root read failed"))}
	_, err = NewRetentionReadAccounts(live, args)
	require.ErrorIs(t, err, live.trie.(*y09RetentionBadRootTrie).err)
	live.trie = main
	live.root = args.Hasher.Compute("another committed root")
	_, err = NewRetentionReadAccounts(live, args)
	require.ErrorIs(t, err, ErrFinalityImport, "the opened adapter must match the claimed root")
}

func TestQualY09InitialHistoryAvailabilityBoundary(t *testing.T) {
	require.True(t, NativeHistoryNotHeld(storage.ErrKeyNotFound))
	require.True(t, NativeHistoryNotHeld(errors.Join(errors.New("cursor"), storage.ErrPersisterNotFoundForEpoch)))
	require.False(t, NativeHistoryNotHeld(errors.New("committed content invalid")))
	err := InitialHistoryUnavailableFault()
	require.ErrorIs(t, err, ErrInitialHistoryUnavailable)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY09InitialExtensionOwnerRequirements(t *testing.T) {
	require.ErrorIs(t, (*FinalityImport)(nil).BindNativeInitialCheckpointExtension(nil), ErrFinalityImport)
	x, _ := j2ExtensionFixture(t)
	require.True(t, x.f.nativeInitialPlaneInstalled())
	require.ErrorIs(t, x.f.extendNativeInitialCheckpoints(nil), ErrFinalityImport)
	shard := x.f.args.SelfShardID
	x.f.args.SelfShardID = core.MetachainShardId
	require.False(t, x.f.nativeInitialPlaneInstalled(), "a shard prior reader cannot serve a metachain extension")
	x.f.args.SelfShardID = shard
	prior := x.f.holderPrior
	x.f.holderPrior = nil
	require.False(t, x.f.nativeInitialPlaneInstalled(), "a shard without its own prior reader has no INITIAL plane")
	x.f.holderPrior = prior
	require.True(t, x.f.nativeInitialPlaneInstalled())
}

func TestQualY09OriginalSelectorMalformedPayloadIsOrdinary(t *testing.T) {
	require.True(t, (*NativeDirectHolderOwner)(nil).RegulatedOriginalCall(nil), "an unbound owner routes to the refusing native path")
	require.True(t, (*NativeDirectHolderOwner)(nil).NamesOriginalToken(nil))
	e := newQualSixEWorld(t)
	owner := e.selector(qualSixRegistered(nil))
	for _, payload := range []string{"ordinary", "ordinary@00@00", NativeInitialSupplyFunctionName + "@00"} {
		call := &transaction.Transaction{Data: []byte(payload)}
		require.False(t, owner.NamesOriginalToken(call), payload)
		require.False(t, owner.RegulatedOriginalCall(call), payload)
	}
	setup := owner.args.Setup
	owner.args.Setup = nil
	call := &transaction.Transaction{Data: []byte(NativeInitialSupplyFunctionName + "@00@00")}
	require.False(t, owner.NamesOriginalToken(call), "a missing supply codec cannot name a token")
	owner.args.Setup = setup
}

func TestQualY09DirectFTTerminalCandidateKeepsStoreFailure(t *testing.T) {
	e := newQualSixEWorld(t)
	owner := e.selector(qualSixRegistered(nil))
	codec := owner.args.Setup.codec
	saved := codec.state.accounts
	defer func() { codec.state.accounts = saved }()
	failure := errors.New("system account read unavailable")
	codec.state.accounts = &y09StartupAccounts{AccountsAdapter: saved, err: failure}
	result := &smartContractResult.SmartContractResult{OriginalTxHash: codec.hasher.Compute("terminal original")}
	candidate, err := owner.directFTTerminalCandidate(result)
	require.True(t, candidate, "a store failure cannot take the ordinary path")
	require.ErrorIs(t, err, failure)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY09DirectFTTerminalCandidateEmptySystemTrieIsOrdinary(t *testing.T) {
	e := newQualSixEWorld(t)
	owner := e.selector(qualSixRegistered(nil))
	codec := owner.args.Setup.codec
	saved := codec.state.accounts
	defer func() { codec.state.accounts = saved }()
	empty := qualContainmentStore(t)
	account, err := empty.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, empty.SaveAccount(account))
	_, err = empty.Commit()
	require.NoError(t, err)
	account, err = empty.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.Empty(t, account.(state.UserAccountHandler).GetRootHash())
	codec.state.accounts = empty
	result := &smartContractResult.SmartContractResult{OriginalTxHash: codec.hasher.Compute("terminal original")}
	candidate, err := owner.directFTTerminalCandidate(result)
	require.NoError(t, err)
	require.False(t, candidate, "an empty system data trie contains no reserved terminal slot")
}

func TestQualY09CurrentHolderClassReadRejectsNonHolderKey(t *testing.T) {
	require.False(t, (*holderNativeClassOwner)(nil).currentDecisionRead(nil, []byte(HolderDecisionKeyPrefix)))
	owner := &holderNativeClassOwner{}
	require.False(t, owner.currentDecisionRead(nil, []byte("DRWA@ordinary@head")))
}
