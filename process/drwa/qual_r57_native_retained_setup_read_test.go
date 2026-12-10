package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/stretchr/testify/require"
)

// All records and the selected parent are produced by the existing native
// setup fixture. These tests only observe committed accounting data, not an
// INITIAL proof, supply operation, or positive admission.
func r57RetainedSetupRead(t *testing.T, origin bool, check func(*SetupShard, *holderPriorReader, *HeaderTimeContext, lifecycleReadView, HolderAppliedPlaneBinding, nativeRetainedSetupState)) {
	t.Helper()
	qualF2NativeHolderCurrentControlRetainedSetup(t, origin,
		func(a *HolderDecisionAdmission, header *HeaderTimeContext, current *currentLocalView, binding HolderAppliedPlaneBinding) {
			setup := a.args.Setup.(*SetupShard)
			prior := a.inputs().finality.holderPrior
			ceb, err := decodeCEB(a.codec, current.body)
			require.NoError(t, err)
			view := lifecycleReadView{token: ceb.token, cebEpoch: ceb.epoch, cebHash: current.hash,
				activation: "Active", lifecycle: "SETUP", tokenType: ceb.tokenType,
				supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
			root, journal := qualSP224State(t, a.args.Accounts)
			accepted, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
			require.NoError(t, err)
			require.Equal(t, binding.Predecessor, accepted.prior.predecessor)
			require.Equal(t, binding.PredecessorRoot, accepted.prior.root)
			require.NotEmpty(t, accepted.positions)
			check(setup, prior, header, view, binding, accepted)
			again, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
			require.NoError(t, err)
			require.Equal(t, accepted, again)
			after, afterJournal := qualSP224State(t, a.args.Accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

func TestQualR57RetainedSetupRefusesUnavailableSelectedRoot(t *testing.T) {
	r57RetainedSetupRead(t, true, func(setup *SetupShard, prior *holderPriorReader, header *HeaderTimeContext, view lifecycleReadView, binding HolderAppliedPlaneBinding, accepted nativeRetainedSetupState) {
		chain := prior.chain.(interface {
			SetLastExecutedBlockHeaderAndRootHash(data.HeaderHandler, []byte, []byte)
		})
		parent, hash, root := prior.chain.GetLastExecutedBlockHeaderAndInfo()
		require.Equal(t, accepted.prior.root, root)
		require.Equal(t, accepted.prior.predecessor, hash)
		require.NoError(t, prior.recheckNativePrior(header, accepted.prior))
		// Only the independently reported selected root becomes unavailable.
		// No retained byte or selected block-lifetime capture changes.
		chain.SetLastExecutedBlockHeaderAndRootHash(parent, hash, nil)
		defer chain.SetLastExecutedBlockHeaderAndRootHash(parent, hash, root)
		got, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Equal(t, nativeRetainedSetupState{}, got)
	})
}

func TestQualR57RetainedSetupNonOriginPositionBudget(t *testing.T) {
	r57RetainedSetupRead(t, false, func(setup *SetupShard, prior *holderPriorReader, header *HeaderTimeContext, view lifecycleReadView, binding HolderAppliedPlaneBinding, accepted nativeRetainedSetupState) {
		require.Empty(t, accepted.supply)
		// The unchanged non-origin record has only position data. The key
		// still fits at the one-byte-short record budget.
		positionKey, err := setup.records.outerKey(positionTrackingPrefix, view.token)
		require.NoError(t, err)
		require.Greater(t, len(accepted.positions)-1, len(positionKey))
		limit := setup.codec.maxBytes
		defer func() { setup.codec.maxBytes = limit }()
		setup.codec.maxBytes = len(accepted.positions) - 1
		got, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, nativeRetainedSetupState{}, got)
	})
}

// A storage outage changes one measured native read. Successful reads use the
// actual persisted bytes, and the wrapper records the exact failed key.
type r57RetainedStorageOutage struct {
	common.StorageManager
	reads, failAt int
	failedKey     []byte
}

func (s *r57RetainedStorageOutage) Get(key []byte) ([]byte, error) {
	s.reads++
	if s.reads == s.failAt {
		s.failedKey = bytes.Clone(key)
		return nil, errF2PriorUnavailable
	}
	return s.StorageManager.Get(key)
}

type r57RetainedOutageTrie struct {
	common.Trie
	outage *r57RetainedStorageOutage
}

func (s *r57RetainedOutageTrie) GetStorageManager() common.StorageManager {
	s.outage.StorageManager = s.Trie.GetStorageManager()
	return s.outage
}

type r57RetainedOutageAccounts struct {
	state.AccountsAdapter
	outage *r57RetainedStorageOutage
}

func (s *r57RetainedOutageAccounts) GetTrie(root []byte) (common.Trie, error) {
	tr, err := s.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &r57RetainedOutageTrie{Trie: tr, outage: s.outage}, nil
}

func TestQualR57RetainedSetupNativeStorageOutage(t *testing.T) {
	r57RetainedSetupRead(t, true, func(setup *SetupShard, prior *holderPriorReader, header *HeaderTimeContext, view lifecycleReadView, binding HolderAppliedPlaneBinding, accepted nativeRetainedSetupState) {
		store := setup.args.Accounts.(*qualNativeStore)
		native := store.AccountsAdapter
		outage := &r57RetainedStorageOutage{}
		store.AccountsAdapter = &r57RetainedOutageAccounts{AccountsAdapter: native, outage: outage}
		defer func() { store.AccountsAdapter = native }()
		root, journal := qualSP224State(t, store)
		got, err := readNativeRetainedSetupState(header, setup, prior, view, binding)
		require.NoError(t, err)
		require.Equal(t, accepted, got)
		count := outage.reads
		require.Positive(t, count)
		require.Less(t, count, 512)
		for at := 1; at <= count; at++ {
			outage.reads, outage.failAt, outage.failedKey = 0, at, nil
			failed, e := readNativeRetainedSetupState(header, setup, prior, view, binding)
			require.NotEmpty(t, outage.failedKey, "native storage read %d", at)
			require.Equal(t, nativeRetainedSetupState{}, failed)
			// Upstream wraps storage errors in a typed diagnostic rather than
			// exposing Unwrap. Assert its exact failed key and error text.
			var diagnostic interface {
				error
				GetKey() []byte
				GetIdentifier() string
			}
			require.ErrorAs(t, e, &diagnostic)
			require.Equal(t, outage.failedKey, diagnostic.GetKey())
			require.EqualError(t, diagnostic, core.NewGetNodeFromDBErrWithKey(outage.failedKey, errF2PriorUnavailable, diagnostic.GetIdentifier()).Error())
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		}
		outage.reads, outage.failAt = 0, 0
		got, err = readNativeRetainedSetupState(header, setup, prior, view, binding)
		require.NoError(t, err)
		require.Equal(t, accepted, got)
	})
}
