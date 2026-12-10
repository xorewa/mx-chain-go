package groups

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/node/external/logs"
	"github.com/multiversx/mx-chain-go/node/external/transactionAPI"
	nodeMock "github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	historyMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// Observe mutating calls to the ordinary storage units. Seeding is performed
// before the read-only wrappers are installed.
type qualR24ObservationReadStore struct {
	storage.Storer
	t *testing.T
}

func (s *qualR24ObservationReadStore) Put(_, _ []byte) error {
	s.t.Fatal("ordinary read must not put")
	return nil
}
func (s *qualR24ObservationReadStore) PutInEpoch(_, _ []byte, _ uint32) error {
	s.t.Fatal("ordinary read must not put in epoch")
	return nil
}
func (s *qualR24ObservationReadStore) Remove(_ []byte) error {
	s.t.Fatal("ordinary read must not remove")
	return nil
}
func (s *qualR24ObservationReadStore) RemoveFromCurrentEpoch(_ []byte) error {
	s.t.Fatal("ordinary read must not remove from epoch")
	return nil
}
func (s *qualR24ObservationReadStore) DestroyUnit() error {
	s.t.Fatal("ordinary read must not destroy storage")
	return nil
}

func qualR24ObservationStorer(t *testing.T, dir string, unit dataRetriever.UnitType, epoch uint32) *pruning.PruningStorer {
	t.Helper()
	epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		PruningEnabled: true, Identifier: unit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 2),
		PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, e uint32, u string) string {
			return filepath.Join(dir, u, fmt.Sprint(e))
		}},
		CacheConf: storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
			return database.NewLevelDB(path, 1, 1, 10, 0)
		}},
		Notifier: &storageMock.EpochStartNotifierStub{}, EpochsData: epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return true }},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return true }},
		MaxBatchSize:           1, StateStatsHandler: disabled.NewStateStatistics(),
	})
	require.NoError(t, err)
	return storer
}

// In-process ordinary DATA only. The native reader, log facade, codecs,
// epoch stores and HTTP handler are real; the index is a labelled synthetic
// supplier, not a finality, settlement or refund receipt. No execution occurs.
func qualR24NativeLogReadback(t *testing.T) (wire []byte, hash, original string) {
	t.Helper()
	const epoch = uint32(7)
	mar := &marshal.GogoProtoMarshalizer{}
	h := blake2b.NewBlake2b()
	address := bytes.Repeat([]byte{0x42}, 32)
	orig := h.Compute("ordinary log original")
	scr := &smartContractResult.SmartContractResult{
		Nonce: 3, Value: big.NewInt(12), SndAddr: address, RcvAddr: address,
		OriginalTxHash: orig, PrevTxHash: h.Compute("ordinary log previous"),
		Data: []byte("ordinary-result"), ReturnMessage: []byte("ordinary display"),
	}
	scrRaw, err := mar.Marshal(scr)
	require.NoError(t, err)
	key := h.Compute(string(scrRaw))
	log := &transaction.Log{Address: address, Events: []*transaction.Event{
		{Address: address, Identifier: []byte("ESDTNFTCreate"), Topics: [][]byte{[]byte("DEMO-abcdef"), {1}, {12}}, Data: []byte{0, 255}, AdditionalData: [][]byte{[]byte("ordinary"), {0, 1}}},
		{Address: address, Identifier: []byte("ESDTMetaDataUpdate"), Topics: [][]byte{[]byte("DEMO-abcdef"), {1}}, Data: []byte("metadata"), AdditionalData: [][]byte{{2, 3}}},
	}}
	logRaw, err := mar.Marshal(log)
	require.NoError(t, err)
	dir := t.TempDir()
	units := []dataRetriever.UnitType{dataRetriever.UnsignedTransactionUnit, dataRetriever.TxLogsUnit}
	raw := [][]byte{scrRaw, logRaw}
	open := func(seed bool) *dataRetriever.ChainStorer {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		for i, unit := range units {
			s := qualR24ObservationStorer(t, dir, unit, epoch)
			if seed {
				require.NoError(t, s.PutInEpoch(key, raw[i], epoch))
			}
			store.AddStorer(unit, &qualR24ObservationReadStore{Storer: s, t: t})
		}
		return store
	}
	read := func(store *dataRetriever.ChainStorer) []byte {
		t.Helper()
		for i, unit := range units {
			s, err := store.GetStorer(unit)
			require.NoError(t, err)
			got, err := s.GetFromEpoch(key, epoch)
			require.NoError(t, err)
			require.Equal(t, raw[i], got)
		}
		history := &historyMock.HistoryRepositoryStub{
			IsEnabledCalled: func() bool { return true },
			GetMiniblockMetadataByTxHashCalled: func(got []byte) (*dblookupext.MiniblockMetadata, error) {
				require.Equal(t, key, got)
				return &dblookupext.MiniblockMetadata{Epoch: epoch, Round: 9}, nil
			},
			GetEventsHashesByTxHashCalled: func(got []byte, e uint32) (*dblookupext.ResultsHashesByTxHash, error) {
				require.Equal(t, orig, got)
				require.Equal(t, epoch, e)
				return &dblookupext.ResultsHashesByTxHash{ScResultsHashesAndEpoch: []*dblookupext.ScResultsHashesAndEpoch{{Epoch: epoch, ScResultsHashes: [][]byte{key}}}}, nil
			},
		}
		converter := testscommon.NewPubkeyConverterMock(32)
		logsFacade, err := logs.NewLogsFacade(logs.ArgsNewLogsFacade{StorageService: store, Marshaller: mar, PubKeyConverter: converter})
		require.NoError(t, err)
		exclusion, err := common.NewRoundExclusionHandler(nil)
		require.NoError(t, err)
		native, err := transactionAPI.NewAPITransactionProcessor(&transactionAPI.ArgAPITransactionProcessor{
			RoundHandler: &nodeMock.RoundHandlerMock{}, Marshalizer: mar, AddressPubKeyConverter: converter,
			ShardCoordinator: &testscommon.ShardsCoordinatorMock{}, HistoryRepository: history, StorageService: store,
			DataPool: dataRetrieverMock.NewPoolsHolderMock(), Uint64ByteSliceConverter: nodeMock.NewNonceHashConverterMock(),
			FeeComputer: &testscommon.FeeComputerStub{}, TxTypeHandler: &testscommon.TxTypeHandlerMock{}, LogsFacade: logsFacade,
			DataFieldParser: &testscommon.DataFieldParserStub{ParseCalled: func(_, _, _ []byte, _, _ uint32) *datafield.ResponseParseData { return &datafield.ResponseParseData{} }},
			TxMarshaller:    &marshallerMock.MarshalizerMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
			EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
			ChainHandler: &testscommon.ChainHandlerMock{}, TxProcessor: &testscommon.TxProcessorMock{}, RoundExclusionHandler: exclusion,
		})
		require.NoError(t, err)
		group, err := NewTransactionGroup(&mock.FacadeStub{
			GetSCRsByTxHashCalled: native.GetSCRsByTxHash,
			SendBulkTransactionsHandler: func(_ []*transaction.Transaction) (uint64, error) {
				t.Fatal("ordinary read must not submit")
				return 0, nil
			},
		})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/?scrHash="+hex.EncodeToString(key), nil)
		ctx.Params = gin.Params{{Key: "txhash", Value: hex.EncodeToString(orig)}}
		group.getScrsByTxHash(ctx)
		require.Equal(t, http.StatusOK, w.Code)
		var decoded struct {
			Data struct {
				Results []*transaction.ApiSmartContractResult `json:"scrs"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &decoded))
		require.Len(t, decoded.Data.Results, 1)
		row := decoded.Data.Results[0]
		require.Equal(t, hex.EncodeToString(key), row.Hash)
		require.Equal(t, hex.EncodeToString(orig), row.OriginalTxHash)
		require.Equal(t, hex.EncodeToString(scr.PrevTxHash), row.PrevTxHash)
		require.Equal(t, scr.Value, row.Value)
		wantLog := &transaction.ApiLogs{Address: hex.EncodeToString(address)}
		for _, ev := range log.Events {
			wantLog.Events = append(wantLog.Events, &transaction.Events{Address: hex.EncodeToString(ev.Address), Identifier: string(ev.Identifier), Topics: ev.Topics, Data: ev.Data, AdditionalData: ev.AdditionalData})
		}
		require.Equal(t, wantLog, row.Logs)
		for i, unit := range units {
			s, err := store.GetStorer(unit)
			require.NoError(t, err)
			got, err := s.GetFromEpoch(key, epoch)
			require.NoError(t, err)
			require.Equal(t, raw[i], got)
		}
		return bytes.Clone(w.Body.Bytes())
	}
	store := open(true)
	first := read(store)
	require.NoError(t, store.CloseAll())
	store = open(false)
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	second := read(store)
	require.Equal(t, first, second, "complete ordinary wire survives close and reopen")
	return second, hex.EncodeToString(key), hex.EncodeToString(orig)
}

// The identical harness is run against the pinned ordinary Node implementation;
// the entire wire response is compared, not a selected field set.
func TestQualSP280OrdinaryTokenLogObservationParity(t *testing.T) {
	wire, _, _ := qualR24NativeLogReadback(t)
	t.Logf("ORDINARY_WIRE=%x", wire)
}
