package groups

import (
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/node/external/transactionAPI"
	nodeMock "github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	historyMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"

	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/stretchr/testify/require"
)

// This fixture capture invokes only the existing ordinary node response owners.
// The native result read owner decodes ordinary storage fixtures. Neither
// the supplied history index nor parent display DTO establishes canonical history.
func TestQualF3SP280ProxyCapture(t *testing.T) {
	parent, original := strings.Repeat("11", 32), strings.Repeat("12", 32)
	first, second, previous := strings.Repeat("21", 32), strings.Repeat("22", 32), strings.Repeat("31", 32)
	addr := strings.Repeat("42", 32)
	wide, ok := new(big.Int).SetString("18446744073709551617", 10)
	require.True(t, ok)
	decode := func(value string) []byte {
		b, err := hex.DecodeString(value)
		require.NoError(t, err)
		return b
	}
	mar := &marshal.GogoProtoMarshalizer{}
	nativeRows := map[string]*smartContractResult.SmartContractResult{
		second: {PrevTxHash: decode(previous), SndAddr: decode(addr), RcvAddr: decode(addr), Value: big.NewInt(7)},
		first:  {OriginalTxHash: decode(parent), PrevTxHash: decode(previous), SndAddr: decode(addr), RcvAddr: decode(addr), Value: wide},
	}
	history := &historyMock.HistoryRepositoryStub{
		IsEnabledCalled: func() bool { return true },
		GetMiniblockMetadataByTxHashCalled: func(hash []byte) (*dblookupext.MiniblockMetadata, error) {
			require.Equal(t, decode(first), hash)
			return &dblookupext.MiniblockMetadata{Epoch: 7, Round: 9}, nil
		},
		GetEventsHashesByTxHashCalled: func(hash []byte, epoch uint32) (*dblookupext.ResultsHashesByTxHash, error) {
			require.Equal(t, decode(parent), hash)
			require.Equal(t, uint32(7), epoch)
			return &dblookupext.ResultsHashesByTxHash{ScResultsHashesAndEpoch: []*dblookupext.ScResultsHashesAndEpoch{
				{Epoch: 7, ScResultsHashes: [][]byte{decode(second), decode(first)}},
			}}, nil
		},
	}
	store := &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
		return &storageStubs.StorerStub{GetFromEpochCalled: func(key []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, uint32(7), epoch)
			row := nativeRows[hex.EncodeToString(key)]
			require.NotNil(t, row)
			return mar.Marshal(row)
		}}, nil
	}}
	exclusion, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	native, err := transactionAPI.NewAPITransactionProcessor(&transactionAPI.ArgAPITransactionProcessor{
		RoundHandler: &nodeMock.RoundHandlerMock{}, Marshalizer: mar, AddressPubKeyConverter: &testscommon.PubkeyConverterMock{},
		ShardCoordinator: &testscommon.ShardsCoordinatorMock{}, HistoryRepository: history, StorageService: store,
		DataPool: dataRetrieverMock.NewPoolsHolderMock(), Uint64ByteSliceConverter: nodeMock.NewNonceHashConverterMock(),
		FeeComputer: &testscommon.FeeComputerStub{}, TxTypeHandler: &testscommon.TxTypeHandlerMock{}, LogsFacade: &testscommon.LogsFacadeStub{},
		DataFieldParser: &testscommon.DataFieldParserStub{ParseCalled: func(_, _, _ []byte, _, _ uint32) *datafield.ResponseParseData { return &datafield.ResponseParseData{} }},
		TxMarshaller:    &marshallerMock.MarshalizerMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{}, TxVersionChecker: &testscommon.TxVersionCheckerStub{},
		ChainHandler: &testscommon.ChainHandlerMock{}, TxProcessor: &testscommon.TxProcessorMock{}, RoundExclusionHandler: exclusion,
	})
	require.NoError(t, err)
	rows, err := native.GetSCRsByTxHash(parent, first)
	require.NoError(t, err)
	require.Len(t, rows, 2)

	emit := func(name string, query string, tx *transaction.ApiTransactionResult, list []*transaction.ApiSmartContractResult) {
		group, err := NewTransactionGroup(&mock.FacadeStub{
			GetTransactionHandler: func(hash string, results bool) (*transaction.ApiTransactionResult, error) {
				require.Equal(t, parent, hash)
				require.Equal(t, strings.Contains(query, "withResults"), results)
				return tx, nil
			},
			GetSCRsByTxHashCalled: func(hash, resultHash string) ([]*transaction.ApiSmartContractResult, error) {
				require.Equal(t, parent, hash)
				require.Equal(t, first, resultHash)
				return list, nil
			},
		})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(w)
		ctx.Request = httptest.NewRequest(http.MethodGet, query, nil)
		ctx.Params = gin.Params{{Key: "txhash", Value: parent}}
		if tx != nil {
			group.getTransaction(ctx)
		} else {
			group.getScrsByTxHash(ctx)
		}
		require.Equal(t, http.StatusOK, w.Code)
		if dir := os.Getenv("F3_ORDINARY_CAPTURE_DIR"); dir != "" {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name+".json"), w.Body.Bytes(), 0600))
		}
	}
	tx := &transaction.ApiTransactionResult{Hash: parent, OriginalTransactionHash: original, Sender: addr, Receiver: addr, SourceShard: 1, DestinationShard: 1, SmartContractResults: rows}
	emit("embedded", "/?withResults=true", tx, nil)
	tx.SmartContractResults = nil
	emit("omitted", "/", tx, nil)
	emit("dedicated", "/?scrHash="+first, nil, rows)
	emit("empty", "/?scrHash="+first, nil, []*transaction.ApiSmartContractResult{})
	emit("unavailable", "/?scrHash="+first, nil, nil)
}
