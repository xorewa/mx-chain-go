package sync

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext/esdtSupply"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
)

func TestStandardTokenSyncFetchMissingMiniBlocks(t *testing.T) {
	cachedHash, firstHash, lastHash := []byte("cached"), []byte("first"), []byte("last")
	cached := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("tx2")}}
	first := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("tx1")}}
	last := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("tx3")}}
	hashes := [][]byte{firstHash, cachedHash, lastHash}
	missing := [][]byte{firstHash, lastHash}
	for _, tc := range []struct {
		name      string
		notify    bool
		available bool
		wantErr   error
	}{
		{"all arrive", true, true, nil},
		{"timeout without delivery", false, false, process.ErrTimeIsOut},
		{"evicted after delivery", true, false, process.ErrMissingBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, requests := 0, 0
			boot := &baseBootstrap{
				requestedHashes:  process.RequiredDataPool{},
				chRcvMiniBlocks:  make(chan bool, 1),
				roundHandler:     &mock.RoundHandlerMock{RoundTimeDuration: 10 * time.Millisecond},
				shardCoordinator: &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 1 }},
				miniBlocksProvider: &mock.MiniBlocksProviderStub{
					GetMiniBlocksFromPoolCalled: func(got [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
						reads++
						if reads == 1 {
							require.Equal(t, hashes, got)
							return []*block.MiniblockAndHash{{Hash: cachedHash, Miniblock: cached}}, missing
						}
						require.Equal(t, missing, got)
						if !tc.available {
							return nil, missing
						}
						// Delivery order differs from header order.
						return []*block.MiniblockAndHash{{Hash: lastHash, Miniblock: last}, {Hash: firstHash, Miniblock: first}}, nil
					},
				},
			}
			boot.receivedMiniblock([]byte("unrequested"), nil)
			require.Empty(t, boot.chRcvMiniBlocks)
			boot.requestHandler = &testscommon.RequestHandlerStub{
				RequestMiniBlocksHandlerCalled: func(shard uint32, got [][]byte) {
					requests++
					require.Equal(t, uint32(1), shard)
					require.Equal(t, missing, got)
					if tc.notify {
						boot.receivedMiniblock(lastHash, last)
						require.Empty(t, boot.chRcvMiniBlocks)
						boot.receivedMiniblock(lastHash, last)
						require.Empty(t, boot.chRcvMiniBlocks, "duplicate does not complete the body")
						boot.receivedMiniblock(firstHash, first)
						require.Len(t, boot.chRcvMiniBlocks, 1)
						require.Empty(t, boot.requestedHashes.ExpectedData())
					}
				},
			}
			got, err := boot.getMiniBlocksRequestingIfMissing(hashes)
			require.Equal(t, 1, requests)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				require.Nil(t, got)
			} else {
				require.NoError(t, err)
				require.Equal(t, block.MiniBlockSlice{first, cached, last}, got)
			}
			if tc.notify {
				require.Equal(t, 2, reads)
			} else {
				require.Equal(t, 1, reads)
			}
		})
	}
}

func TestStandardTokenSyncMetaPrefetch(t *testing.T) {
	hash := []byte("tx-miniblock")
	for _, tc := range []struct {
		name        string
		header      data.HeaderHandler
		missing     bool
		wantRead    bool
		wantRequest bool
	}{
		{"body missing", &block.MetaBlock{Nonce: 11, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash}}}, true, true, true},
		{"body cached", &block.MetaBlock{Nonce: 11, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash}}}, false, true, false},
		{"old header", &block.MetaBlock{Nonce: 10}, true, false, false},
		{"too far ahead", &block.MetaBlock{Nonce: 100}, true, false, false},
		{"shard header", &block.Header{Nonce: 11}, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, request := false, false
			boot := &MetaBootstrap{baseBootstrap: &baseBootstrap{
				chainHandler: &testscommon.ChainHandlerStub{
					GetGenesisHeaderCalled:      func() data.HeaderHandler { return &block.MetaBlock{} },
					GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return &block.MetaBlock{Nonce: 10} },
				},
				forkDetector:     &processMocks.ForkDetectorStub{ProbableHighestNonceCalled: func() uint64 { return 12 }},
				shardCoordinator: &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 7 }},
				miniBlocksProvider: &mock.MiniBlocksProviderStub{GetMiniBlocksFromPoolCalled: func(got [][]byte) ([]*block.MiniblockAndHash, [][]byte) {
					read = true
					require.Equal(t, [][]byte{hash}, got)
					if tc.missing {
						return nil, got
					}
					return []*block.MiniblockAndHash{{Hash: hash, Miniblock: &block.MiniBlock{}}}, nil
				}},
				requestHandler: &testscommon.RequestHandlerStub{RequestMiniBlocksHandlerCalled: func(shard uint32, got [][]byte) {
					require.Equal(t, uint32(7), shard)
					require.Equal(t, [][]byte{hash}, got)
					request = true
				}},
			}}
			boot.requestMiniBlocksFromHeaderWithNonceIfMissing(tc.header)
			require.Equal(t, tc.wantRead, read)
			require.Equal(t, tc.wantRequest, request)
		})
	}
}

func TestStandardTokenSyncRestoreScheduledRoot(t *testing.T) {
	headerRoot, scheduledRoot, previousRoot, headerHash := []byte("header root"), []byte("scheduled root"), []byte("previous root"), []byte("header hash")
	header := &block.HeaderV2{Header: &block.Header{Nonce: 7, RootHash: headerRoot}}
	for _, lost := range []bool{false, true} {
		name := "persisted schedule"
		if lost {
			name = "missing schedule"
		}
		t.Run(name, func(t *testing.T) {
			var saved *process.ScheduledInfo
			var current, executed data.HeaderHandler
			var currentRoot, currentHash, revertedRoot []byte
			boot := &baseBootstrap{
				chainHandler: &testscommon.ChainHandlerStub{
					SetCurrentBlockHeaderAndRootHashCalled: func(h data.HeaderHandler, root []byte) error { current = h; currentRoot = root; return nil },
					SetCurrentBlockHeaderHashCalled:        func(h []byte) { currentHash = h },
					SetLastExecutedBlockHeaderAndRootHashCalled: func(h data.HeaderHandler, hash, root []byte) {
						executed = h
						require.Equal(t, headerHash, hash)
						require.Equal(t, previousRoot, root)
					},
				},
				scheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{
					RollBackToBlockCalled: func(hash []byte) error {
						require.Equal(t, headerHash, hash)
						if lost {
							return errors.New("schedule missing")
						}
						return nil
					},
					SetScheduledInfoCalled: func(info *process.ScheduledInfo) { saved = info },
					GetScheduledRootHashCalled: func() []byte {
						if lost {
							require.NotNil(t, saved)
							return saved.RootHash
						}
						return scheduledRoot
					},
				},
				blockProcessor: &testscommon.BlockProcessorStub{RevertStateToBlockCalled: func(h data.HeaderHandler, root []byte) error {
					require.Same(t, header, h)
					revertedRoot = root
					return nil
				}},
			}
			boot.restoreState(headerHash, header, previousRoot)
			require.Same(t, header, current)
			require.Same(t, header, executed)
			require.Equal(t, previousRoot, currentRoot)
			require.Equal(t, headerHash, currentHash)
			if lost {
				require.Equal(t, headerRoot, revertedRoot)
				require.Empty(t, saved.IntermediateTxs)
				require.Empty(t, saved.MiniBlocks)
				require.Equal(t, process.GetZeroGasAndFees(), saved.GasAndFees)
			} else {
				require.Nil(t, saved)
				require.Equal(t, scheduledRoot, revertedRoot)
			}
		})
	}
}

func TestStandardTokenSyncReadPersistedProof(t *testing.T) {
	hash := []byte("committed header")
	m := &marshal.GogoProtoMarshalizer{}
	proof := &block.HeaderProof{HeaderHash: hash}
	encoded, err := m.Marshal(proof)
	require.NoError(t, err)
	for _, tc := range []struct {
		name       string
		cached     bool
		storeError bool
		getError   bool
		want       bool
	}{
		{"cache", true, false, false, true},
		{"storage", false, false, false, true},
		{"unavailable store", false, true, false, false},
		{"missing proof", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, additions := 0, 0
			boot := &baseBootstrap{
				marshalizer:      m,
				shardCoordinator: &mock.CoordinatorStub{},
				proofs: &poolMock.ProofsPoolMock{
					HasProofCalled: func(shard uint32, got []byte) bool {
						require.Zero(t, shard)
						require.Equal(t, hash, got)
						return tc.cached
					},
					AddProofCalled: func(got data.HeaderProofHandler) bool { additions++; require.Equal(t, proof, got); return true },
				},
				store: &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					reads++
					require.Equal(t, dataRetriever.ProofsUnit, unit)
					if tc.storeError {
						return nil, storage.ErrKeyNotFound
					}
					return &storageMock.StorerStub{GetCalled: func(got []byte) ([]byte, error) {
						require.Equal(t, hash, got)
						if tc.getError {
							return nil, storage.ErrKeyNotFound
						}
						return encoded, nil
					}}, nil
				}},
			}
			require.Equal(t, tc.want, boot.hasProofInCacheOrStorage(hash))
			if tc.cached {
				require.Zero(t, reads)
			} else {
				require.Equal(t, 1, reads)
			}
			if tc.want && !tc.cached {
				require.Equal(t, 1, additions)
			} else {
				require.Zero(t, additions)
			}
		})
	}
}

func TestStandardTokenSyncRepopulateFungibleSupplies(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	tokenKey := []byte("ELRONDesdtTOK-abcdef")
	token := []byte("TOK-abcdef")
	addresses := [][]byte{[]byte("holder1"), []byte("holder2")}
	dataRoot := []byte("data root")
	mainRoot := []byte("main root")
	accountBytes, err := m.Marshal(&accounts.UserAccountData{RootHash: dataRoot})
	require.NoError(t, err)
	wanted := big.NewInt(61)
	for _, tc := range []struct {
		name      string
		iterErr   error
		writeErr  error
		noStorage bool
	}{
		{"sum both holders", nil, nil, false},
		{"unavailable account trie", errors.New("account read failed"), nil, false},
		{"unavailable supplies store", nil, nil, true},
		{"failed supply write", nil, errors.New("write failed"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accs := make(map[string]vmcommon.AccountHandler)
			for i, addr := range addresses {
				value := big.NewInt(int64(30 + i))
				tokenBytes, err := m.Marshal(&esdt.ESDigitalToken{Value: value})
				require.NoError(t, err)
				acc, err := accounts.NewUserAccount(addr, &trieMock.DataTrieTrackerStub{}, &trieMock.TrieLeafParserStub{})
				require.NoError(t, err)
				acc.SetRootHash(dataRoot)
				acc.SetDataTrie(&trieMock.TrieStub{
					RootCalled: func() ([]byte, error) { return dataRoot, nil },
					GetAllLeavesOnChannelCalled: func(ch *common.TrieIteratorChannels, _ context.Context, root []byte, _ common.KeyBuilder, _ common.TrieLeafParser) error {
						require.Equal(t, dataRoot, root)
						ch.LeavesChan <- keyValStorage.NewKeyValStorage(tokenKey, tokenBytes)
						close(ch.LeavesChan)
						return nil
					},
				})
				accs[string(addr)] = acc
			}
			writes := 0
			boot := &baseBootstrap{
				repopulateTokensSupplies: true,
				marshalizer:              m,
				accounts: &stateMock.AccountsStub{
					RootHashCalled: func() ([]byte, error) { return mainRoot, tc.iterErr },
					GetAllLeavesCalled: func(ch *common.TrieIteratorChannels, _ context.Context, root []byte, _ common.TrieLeafParser) error {
						require.Equal(t, mainRoot, root)
						for _, addr := range addresses {
							ch.LeavesChan <- keyValStorage.NewKeyValStorage(addr, accountBytes)
						}
						close(ch.LeavesChan)
						return nil
					},
					GetExistingAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
						require.Contains(t, accs, string(addr))
						return accs[string(addr)], nil
					},
				},
				store: &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					require.Equal(t, dataRetriever.ESDTSuppliesUnit, unit)
					if tc.noStorage {
						return nil, storage.ErrKeyNotFound
					}
					return &storageMock.StorerStub{PutCalled: func(key, raw []byte) error {
						writes++
						require.Equal(t, token, key)
						var got esdtSupply.SupplyESDT
						require.NoError(t, m.Unmarshal(&got, raw))
						require.Equal(t, wanted, got.Supply)
						require.True(t, got.RecomputedSupply)
						return tc.writeErr
					}}, nil
				}},
			}
			err := boot.handleAccountsTrieIteration()
			switch {
			case tc.iterErr != nil:
				require.ErrorIs(t, err, tc.iterErr)
				require.Zero(t, writes)
			case tc.noStorage:
				require.ErrorIs(t, err, storage.ErrKeyNotFound)
				require.Zero(t, writes)
			case tc.writeErr != nil:
				require.ErrorIs(t, err, tc.writeErr)
				require.Equal(t, 1, writes)
			default:
				require.NoError(t, err)
				require.Equal(t, 1, writes)
			}
		})
	}
}
