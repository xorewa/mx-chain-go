package drwa

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/throttler"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/syncer"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/storageMarker"
	"github.com/stretchr/testify/require"
)

// Header commitment test only: ordinary serialized header DATA, not a
// consensus proof, network header, or admission.
func TestQualR50SP222R1MetaHeaderCommitment(t *testing.T) {
	args := qualReaderArgs(false)
	digest := args.Hasher.Compute("synthetic header data")
	baseResult := func() *block.BaseMetaExecutionResult {
		return &block.BaseMetaExecutionResult{
			BaseExecutionResult:    &block.BaseExecutionResult{HeaderHash: bytes.Clone(digest), HeaderNonce: 9, RootHash: bytes.Clone(digest)},
			ValidatorStatsRootHash: bytes.Clone(digest), AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0),
		}
	}
	header := &block.MetaBlockV3{
		Nonce: 11, Epoch: 2, Round: 30, PrevHash: bytes.Clone(digest),
		ShardInfo:           []block.ShardData{{HeaderHash: bytes.Clone(digest), ShardID: 1, Nonce: 5}},
		ShardInfoProposal:   []block.ShardDataProposal{{HeaderHash: bytes.Clone(digest), ShardID: 1, Nonce: 6}},
		ExecutionResults:    []*block.MetaExecutionResult{{ExecutionResult: baseResult(), DeveloperFees: big.NewInt(0), AccumulatedFees: big.NewInt(0)}},
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: baseResult(), NotarizedInRound: 29},
	}
	raw, err := args.Marshaller.Marshal(header)
	require.NoError(t, err)
	want, err := core.CalculateHash(args.Marshaller, args.Hasher, header)
	require.NoError(t, err)
	require.Equal(t, want, args.Hasher.Compute(string(raw)), "native header hash and exact client bytes agree")

	for _, tc := range []struct {
		name   string
		change func(*block.MetaBlockV3)
	}{
		{"PrevHash", func(h *block.MetaBlockV3) { h.PrevHash[0] ^= 1 }},
		{"ShardInfo", func(h *block.MetaBlockV3) { h.ShardInfo[0].HeaderHash[0] ^= 1 }},
		{"ShardInfoProposal", func(h *block.MetaBlockV3) { h.ShardInfoProposal[0].HeaderHash[0] ^= 1 }},
		{"ExecutionResults header", func(h *block.MetaBlockV3) {
			h.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderHash[0] ^= 1
		}},
		{"ExecutionResults root", func(h *block.MetaBlockV3) { h.ExecutionResults[0].ExecutionResult.BaseExecutionResult.RootHash[0] ^= 1 }},
		{"LastExecutionResult header", func(h *block.MetaBlockV3) {
			h.LastExecutionResult.ExecutionResult.BaseExecutionResult.HeaderHash[0] ^= 1
		}},
		{"LastExecutionResult root", func(h *block.MetaBlockV3) { h.LastExecutionResult.ExecutionResult.BaseExecutionResult.RootHash[0] ^= 1 }},
		{"LastExecutionResult round", func(h *block.MetaBlockV3) { h.LastExecutionResult.NotarizedInRound++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh := &block.MetaBlockV3{}
			require.NoError(t, args.Marshaller.Unmarshal(fresh, raw))
			before, err := core.CalculateHash(args.Marshaller, args.Hasher, fresh)
			require.NoError(t, err)
			require.Equal(t, want, before)
			tc.change(fresh)
			changed, err := args.Marshaller.Marshal(fresh)
			require.NoError(t, err)
			got, err := core.CalculateHash(args.Marshaller, args.Hasher, fresh)
			require.NoError(t, err)
			require.NotEqual(t, raw, changed)
			require.NotEqual(t, want, got)
			require.Equal(t, got, args.Hasher.Compute(string(changed)))
		})
	}
}

// Synthetic R1 storage only. A root handed off by a checkpoint is restored
// using the real AccountsDB on a fresh disk cache. This is not a live
// epoch-start sync or proof of validator authentication.
func TestQualR50SP222R1DiskRootRestoreAndReplacement(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	args := qualReaderArgs(false)
	path := filepath.Join(t.TempDir(), "r1")
	store, closeStore := qualConvergenceDiskOpen(t, path, false)
	a, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-retained-leaf"), []byte("retained")))
	require.NoError(t, store.SaveAccount(a))
	_, err = store.Commit()
	require.NoError(t, err)
	window := func(db *qualNativeStore) *metaLinkWindow {
		return &metaLinkWindow{state: &protectedState{accounts: db}, entries: entries, hashBytes: args.Hasher.Size()}
	}
	w := window(store)
	original := args.Hasher.Compute("synthetic retained header")
	first := &block.MetaBlockV3{Nonce: 1, PrevHash: original}
	require.NoError(t, w.recordPredecessor(first))
	root, err := store.Commit()
	require.NoError(t, err)
	closeStore()

	reopened, closeReopened := qualConvergenceDiskOpen(t, path, false)
	defer closeReopened()
	require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	w = window(reopened)
	match, err := w.contains(1, 0, original)
	require.NoError(t, err)
	require.True(t, match)
	before, err := reopened.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, before)

	newHash := args.Hasher.Compute("synthetic replacement header")
	replacement := &block.MetaBlockV3{Nonce: entries + 1, PrevHash: newHash}
	require.NoError(t, w.recordPredecessor(replacement))
	require.NoError(t, reopened.RevertToSnapshot(0))
	after, err := reopened.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	match, err = w.contains(1, 0, original)
	require.NoError(t, err)
	require.True(t, match)

	// Commit a separate successor after rollback, then read it from a fresh
	// root and cache. Neither the old physical slot nor the rejected state
	// survives in the replacement root.
	other := args.Hasher.Compute("synthetic committed successor")
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: entries + 1, PrevHash: other}))
	newRoot, err := reopened.Commit()
	require.NoError(t, err)
	require.NotEqual(t, root, newRoot)
	closeReopened()

	fresh, closeFresh := qualConvergenceDiskOpen(t, path, false)
	defer closeFresh()
	require.NoError(t, fresh.RecreateTrie(holders.NewDefaultRootHashesHolder(newRoot)))
	w = window(fresh)
	match, err = w.contains(entries+1, entries, other)
	require.NoError(t, err)
	require.True(t, match)
	match, err = w.contains(entries+1, entries, newHash)
	require.NoError(t, err)
	require.False(t, match)
	match, err = w.contains(entries+1, 0, original)
	require.NoError(t, err)
	require.False(t, match)
}

// Use the same real user-account synchronizer that epochStartBootstrap invokes.
// The local trie-node supplier reads only the committed synthetic source store;
// it does not assert header finality or a successful network bootstrap.
func TestQualR50SP222R1NativeCheckpointSync(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	hasher, marshaller := integrationtests.TestHasher, integrationtests.TestMarshalizer
	newStore := func() (*state.AccountsDB, common.StorageManager) {
		args := testStorage.GetStorageManagerArgs()
		args.Hasher, args.Marshalizer = hasher, marshaller
		manager, err := trie.NewTrieStorageManager(args)
		require.NoError(t, err)
		adb, _ := qualNativeDiskAccounts(manager, flags)
		require.NotNil(t, adb)
		t.Cleanup(func() {
			require.NoError(t, adb.Close())
			require.NoError(t, manager.Close())
		})
		return adb, manager
	}
	source, sourceManager := newStore()
	account, err := source.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-checkpoint-leaf"), []byte("retained")))
	require.NoError(t, source.SaveAccount(account))
	_, err = source.Commit()
	require.NoError(t, err)
	w := &metaLinkWindow{state: &protectedState{accounts: source}, entries: entries, hashBytes: hasher.Size()}
	first, second := hasher.Compute("synthetic epoch predecessor"), hasher.Compute("synthetic epoch boundary")
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 1, Epoch: 1, PrevHash: first}))
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 2, Epoch: 2, PrevHash: second}))
	root, err := source.Commit()
	require.NoError(t, err)

	target, targetManager := newStore()
	cacher := cache.NewCacherMock()
	serve := func(hashes [][]byte) {
		for _, hash := range hashes {
			value, readErr := sourceManager.Get(hash)
			if readErr != nil {
				continue
			}
			node, nodeErr := trie.NewInterceptedTrieNode(value, hasher)
			if nodeErr == nil {
				cacher.Put(hash, node, len(value))
			}
		}
	}
	thr, err := throttler.NewNumGoRoutinesThrottler(2)
	require.NoError(t, err)
	sync, err := syncer.NewUserAccountsSyncer(syncer.ArgsNewUserAccountsSyncer{
		ArgsNewBaseAccountsSyncer: syncer.ArgsNewBaseAccountsSyncer{
			Hasher: hasher, Marshalizer: marshaller, TrieStorageManager: targetManager,
			RequestHandler: &testscommon.RequestHandlerStub{
				RequestTrieNodesCalled:         func(_ uint32, hashes [][]byte, _ string) { serve(hashes) },
				RequestTrieNodesForEpochCalled: func(_ uint32, hashes [][]byte, _ string, _ uint32) { serve(hashes) },
			},
			Timeout: time.Second, Cacher: cacher,
			UserAccountsSyncStatisticsHandler: &testscommon.SizeSyncStatisticsHandlerStub{},
			AppStatusHandler:                  &statusHandler.AppStatusHandlerStub{},
			EnableEpochsHandler:               flags, MaxTrieLevelInMemory: 5, MaxHardCapForMissingNodes: 100, TrieSyncerVersion: 3,
		},
		ShardId: core.MetachainShardId, Throttler: thr, AddressPubKeyConverter: &testscommon.PubkeyConverterMock{},
	})
	require.NoError(t, err)
	require.NoError(t, sync.SyncAccounts(root, storageMarker.NewTrieStorageMarker()))
	require.NoError(t, target.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	restored := &metaLinkWindow{state: &protectedState{accounts: target}, entries: entries, hashBytes: hasher.Size()}
	for nonce, hash := range [][]byte{first, second} {
		match, err := restored.contains(2, uint64(nonce), hash)
		require.NoError(t, err)
		require.True(t, match)
	}
	got, err := target.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, got)
	user, err := restored.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := user.RetrieveValue([]byte("ordinary-checkpoint-leaf"))
	require.NoError(t, err)
	require.Equal(t, []byte("retained"), raw)
}
