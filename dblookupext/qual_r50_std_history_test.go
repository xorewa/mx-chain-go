package dblookupext

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dblookupext/esdtSupply"
	poolmock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestQualR50StdHistoryPersistenceErrors(t *testing.T) {
	unavailable := errors.New("ordinary history store unavailable")
	args := createMockHistoryRepoArgs(4)
	args.EpochByHashStorer = &storageMock.StorerStub{PutCalled: func([]byte, []byte) error { return unavailable }}
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	mb := &block.MiniBlock{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary-tx")}}
	require.ErrorIs(t, repo.recordBlock([]byte("header"), 4, 1, 2, []*block.MiniBlock{mb}), unavailable)
	require.ErrorIs(t, repo.recordMiniblock([]byte("header"), 1, 2, mb, 4), unavailable)

	args = createMockHistoryRepoArgs(4)
	args.MiniblocksMetadataStorer = &storageMock.StorerStub{PutInEpochCalled: func([]byte, []byte, uint32) error { return unavailable }}
	repo, err = NewHistoryRepository(args)
	require.NoError(t, err)
	require.ErrorIs(t, repo.recordMiniblock([]byte("header"), 1, 2, mb, 4), unavailable)
	// A peer miniblock does not create ordinary transaction history; a failed body
	// write likewise leaves the transaction query unavailable.
	require.NoError(t, repo.recordBlock([]byte("header"), 4, 1, 2, []*block.MiniBlock{{Type: block.PeerBlock}, mb}))
	result, err := repo.GetMiniblockMetadataByTxHash([]byte("ordinary-tx"))
	require.Error(t, err)
	require.Nil(t, result)

	args = createMockHistoryRepoArgs(4)
	attempts := 0
	args.MiniblockHashByTxHashStorer = &storageMock.StorerStub{PutCalled: func(k, v []byte) error {
		attempts++
		require.Equal(t, []byte("ordinary-tx"), k)
		require.NotEmpty(t, v)
		return unavailable
	}}
	repo, err = NewHistoryRepository(args)
	require.NoError(t, err)
	require.NoError(t, repo.recordMiniblock([]byte("header"), 1, 2, mb, 4))
	require.Equal(t, 1, attempts)
	hash, err := repo.computeMiniblockHash(mb)
	require.NoError(t, err)
	result, err = repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.NoError(t, err)
	require.Equal(t, uint64(2), result.Round)
}
func TestQualR50StdHistoryCodecUnavailable(t *testing.T) {
	args := createMockHistoryRepoArgs(3)
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	mb := &block.MiniBlock{Type: block.TxBlock}
	hash, err := repo.computeMiniblockHash(mb)
	require.NoError(t, err)
	require.NoError(t, repo.recordMiniblock([]byte("header"), 1, 2, mb, 3))
	repo.marshalizer = marshallerMock.MarshalizerMock{Fail: true}
	require.ErrorIs(t, repo.recordMiniblock([]byte("header"), 1, 2, mb, 3), marshallerMock.ErrMockMarshalizer)
	require.ErrorIs(t, repo.putMiniblockMetadata(hash, &MiniblockMetadata{Epoch: 3}), marshallerMock.ErrMockMarshalizer)
	got, err := repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.ErrorIs(t, err, marshallerMock.ErrMockMarshalizer)
	require.Nil(t, got)
	repo.marshalizer = marshallerMock.MarshalizerMock{}
	repo.miniblocksMetadataStorer = &storageMock.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) { return nil, errors.New("offline") }}
	got, err = repo.GetMiniblockMetadataByMiniblockHash(hash)
	require.ErrorContains(t, err, "offline")
	require.Nil(t, got)
}

func TestQualR50StdHistoryExecutionStoreUnavailable(t *testing.T) {
	unavailable := errors.New("ordinary execution history offline")
	for _, failAt := range []string{"execution epoch index", "supply log index"} {
		t.Run(failAt, func(t *testing.T) {
			args := createMockHistoryRepoArgs(4)
			args.DataPool = poolmock.NewPoolsHolderMock()
			key := []byte("ordinary-execution")
			args.DataPool.PostProcessTransactions().Put(key, map[block.Type]map[string]data.TransactionHandler{}, 0)
			args.DataPool.PostProcessTransactions().Put(common.PrepareLogEventsKey(key), []data.LogDataHandler{}, 0)
			args.DataPool.ExecutedMiniBlocks().Put(key, []*block.MiniBlock{}, 0)
			if failAt == "execution epoch index" {
				args.EpochByHashStorer = &storageMock.StorerStub{PutCalled: func(k, v []byte) error {
					if bytes.Equal(k, key) {
						return unavailable
					}
					return nil
				}}
			} else {
				args.ESDTSuppliesHandler = &r50HistoryUnavailableSupply{err: unavailable}
			}
			repo, err := NewHistoryRepository(args)
			require.NoError(t, err)
			header := &block.HeaderV3{Epoch: 4, Nonce: 9, Round: 11, ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: key, HeaderEpoch: 4, HeaderNonce: 8, HeaderRound: 10}}}}
			require.ErrorIs(t, repo.RecordBlock([]byte("ordinary-header"), header, &block.Body{}, nil, nil, nil, nil), unavailable)
			noRecord, err := repo.GetMiniblockMetadataByMiniblockHash([]byte("unknown"))
			require.Error(t, err)
			require.Nil(t, noRecord)
		})
	}
	args := createMockHistoryRepoArgs(4)
	args.MiniblocksMetadataStorer = &storageMock.StorerStub{PutInEpochCalled: func([]byte, []byte, uint32) error { return unavailable }}
	repo, err := NewHistoryRepository(args)
	require.NoError(t, err)
	// An optional intra-shard result index is unavailable, while the native
	// history writer continues without manufacturing a transaction index.
	require.NoError(t, repo.recordExecutionData([]byte("header"), 4, 1, 2, nil, nil, []*block.MiniBlock{{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary")}}}, nil))
	record, err := repo.GetMiniblockMetadataByTxHash([]byte("ordinary"))
	require.Error(t, err)
	require.Nil(t, record)
	repo.OnNotarizedBlocks(0, nil, nil)
	require.NoError(t, repo.RevertBlock(nil, nil))
}

type r50HistoryUnavailableSupply struct{ err error }

func (s *r50HistoryUnavailableSupply) ProcessLogs(uint64, []data.LogDataHandler) error { return s.err }
func (s *r50HistoryUnavailableSupply) RevertChanges(data.HeaderHandler, data.BodyHandler) error {
	return s.err
}
func (s *r50HistoryUnavailableSupply) GetESDTSupply(string) (*esdtSupply.SupplyESDT, error) {
	return nil, s.err
}
func (s *r50HistoryUnavailableSupply) IsInterfaceNil() bool { return s == nil }
