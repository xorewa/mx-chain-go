package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	dbLookupExtMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// The first line is the native API error string (empty on success), followed
// by the JSON result bytes. Both were captured from pinned upstream execution.
func sp218CheckNativeGolden(t *testing.T, wire []byte) {
	t.Helper()
	name := strings.ReplaceAll(t.Name(), "/", "_")
	want, err := os.ReadFile(filepath.Join("testdata", "sp218-upstream-5123176d1f", name+".golden"))
	require.NoError(t, err)
	require.Equal(t, string(want), string(wire), "upstream bytes %q; candidate bytes %q", want, wire)
}

type sp218ResultCoordinate struct {
	unit  dataRetriever.UnitType
	epoch uint32
	key   string
}

func TestQualSP218OrdinaryNativeResultWireIdentity(t *testing.T) {
	const epoch = uint32(7)
	txHash := []byte("ordinary-tx")
	recHash := []byte("receipt-lookup")
	scr1, scr2 := []byte("scr-lookup-one"), []byte("scr-lookup-two")
	rec := &receipt.Receipt{TxHash: txHash, SndAddr: []byte("sender"), Value: big.NewInt(99), Data: []byte("insufficient funds")}
	sender, receiver := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	result := &smartContractResult.SmartContractResult{OriginalTxHash: txHash, PrevTxHash: []byte("previous"), SndAddr: receiver, RcvAddr: sender, Value: big.NewInt(13), Nonce: 9, GasPrice: 1000000000, GasLimit: 50000, Data: []byte("ordinary result"), ReturnMessage: []byte("result")}
	second := &smartContractResult.SmartContractResult{OriginalTxHash: txHash, PrevTxHash: scr1, SndAddr: []byte("sender"), RcvAddr: []byte("receiver"), Value: big.NewInt(0), Nonce: 10, Data: []byte("@6f6b")}
	logs := &transaction.ApiLogs{Address: "ordinary", Events: []*transaction.Events{{Address: "ordinary", Identifier: "ESDTTransfer", Topics: [][]byte{[]byte("TOKEN-abcdef"), {1}}, Data: []byte("value")}}}
	scrGroups := []*dblookupext.ScResultsHashesAndEpoch{{Epoch: epoch, ScResultsHashes: [][]byte{scr1}}, {Epoch: epoch + 1, ScResultsHashes: [][]byte{scr2}}}
	unsigned := dataRetriever.UnsignedTransactionUnit
	receipts := dataRetriever.ReceiptsUnit
	type resultCase struct {
		name      string
		round     uint64
		history   *dblookupext.ResultsHashesByTxHash
		withLogs  bool
		failed    bool
		wantReads []sp218ResultCoordinate
		fault     string
	}
	cases := []resultCase{
		{"none", 10, nil, false, false, nil, ""},
		{"logs-only", 10, nil, true, false, nil, ""},
		{"empty-history", 10, &dblookupext.ResultsHashesByTxHash{}, false, false, nil, ""},
		{"legacy-receipt", 10, &dblookupext.ResultsHashesByTxHash{ReceiptsHash: recHash}, false, true, []sp218ResultCoordinate{{unsigned, epoch, string(recHash)}}, ""},
		{"current-receipt-with-logs", 20, &dblookupext.ResultsHashesByTxHash{ReceiptsHash: recHash}, true, true, []sp218ResultCoordinate{{receipts, epoch, string(recHash)}}, ""},
		{"scrs", 10, &dblookupext.ResultsHashesByTxHash{ScResultsHashesAndEpoch: scrGroups}, false, false, []sp218ResultCoordinate{{unsigned, epoch, string(scr1)}, {unsigned, epoch + 1, string(scr2)}}, ""},
		{"scrs-logs-failed", 20, &dblookupext.ResultsHashesByTxHash{ScResultsHashesAndEpoch: scrGroups}, true, true, []sp218ResultCoordinate{{unsigned, epoch, string(scr1)}, {unsigned, epoch + 1, string(scr2)}}, ""},
	}
	for _, fault := range []string{"storer", "read", "decode"} {
		recReads := []sp218ResultCoordinate{{receipts, epoch, string(recHash)}}
		scrReads := []sp218ResultCoordinate{{unsigned, epoch, string(scr1)}}
		if fault == "storer" {
			recReads = nil
			scrReads = nil
		}
		cases = append(cases,
			resultCase{"receipt-" + fault, 20, &dblookupext.ResultsHashesByTxHash{ReceiptsHash: recHash}, true, false, recReads, fault},
			resultCase{"scr-" + fault, 20, &dblookupext.ResultsHashesByTxHash{ScResultsHashesAndEpoch: scrGroups}, true, false, scrReads, fault},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			run := func(dedicated bool) ([]byte, []sp218ResultCoordinate, []string) {
				var reads []sp218ResultCoordinate
				var logReads []string
				marshalizer := &mock.MarshalizerFake{}
				byCoordinate := map[sp218ResultCoordinate]interface{}{
					{unsigned, epoch, string(recHash)}:  rec,
					{receipts, epoch, string(recHash)}:  rec,
					{unsigned, epoch, string(scr1)}:     result,
					{unsigned, epoch + 1, string(scr2)}: second,
				}
				dataStore := &storageStubs.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
					if tc.fault == "storer" {
						if len(tc.history.ReceiptsHash) > 0 {
							require.Equal(t, receipts, unit)
						} else {
							require.Equal(t, unsigned, unit)
						}
						return nil, errors.New("ordinary storer unavailable")
					}
					return &storageStubs.StorerStub{GetFromEpochCalled: func(key []byte, e uint32) ([]byte, error) {
						coord := sp218ResultCoordinate{unit, e, string(key)}
						reads = append(reads, coord)
						value, ok := byCoordinate[coord]
						require.True(t, ok, "unexpected read: %+v", coord)
						switch tc.fault {
						case "read":
							return nil, errors.New("ordinary record unavailable")
						case "decode":
							return []byte("{"), nil
						}
						return marshalizer.Marshal(value)
					}}, nil
				}}
				history := &dbLookupExtMock.HistoryRepositoryStub{
					IsEnabledCalled: func() bool { return true },
					GetMiniblockMetadataByTxHashCalled: func(h []byte) (*dblookupext.MiniblockMetadata, error) {
						require.Equal(t, scr1, h)
						return &dblookupext.MiniblockMetadata{Epoch: epoch, Round: tc.round}, nil
					},
					GetEventsHashesByTxHashCalled: func(h []byte, e uint32) (*dblookupext.ResultsHashesByTxHash, error) {
						require.Equal(t, txHash, h)
						require.Equal(t, epoch, e)
						if tc.history == nil {
							return nil, dblookupext.ErrNotFoundInStorage
						}
						return tc.history, nil
					},
				}
				logsFacade := &testscommon.LogsFacadeStub{GetLogCalled: func(h []byte, e uint32) (*transaction.ApiLogs, error) {
					logReads = append(logReads, fmt.Sprintf("%s/%d", h, e))
					if tc.withLogs && (string(h) == string(txHash) || string(h) == string(scr1)) {
						return logs, nil
					}
					return nil, nil
				}}
				parser := &testscommon.DataFieldParserStub{ParseCalled: func(data, sender, receiver []byte, _ uint32, e uint32) *datafield.ResponseParseData {
					if string(data) == string(result.Data) {
						require.Equal(t, epoch, e)
					} else {
						require.Equal(t, epoch+1, e)
					}
					return &datafield.ResponseParseData{}
				}}
				rounds := &testscommon.EnableRoundsHandlerStub{IsFlagEnabledInRoundCalled: func(flag common.EnableRoundFlag, r uint64) bool {
					require.Equal(t, common.SupernovaRoundFlag, flag)
					require.Equal(t, tc.round, r)
					return r >= 20
				}}
				converter := &testscommon.PubkeyConverterMock{}
				coordinator := mock.NewOneShardCoordinatorMock()
				unmarshaler := newTransactionUnmarshaller(marshalizer, converter, parser, coordinator, &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
				arp := newAPITransactionResultProcessor(converter, history, dataStore, marshalizer, unmarshaler, logsFacade, coordinator, parser, rounds)
				var payload interface{}
				var errorText string
				if dedicated {
					atp := &apiTransactionProcessor{historyRepository: history, transactionResultsProcessor: arp}
					scrs, err := atp.GetSCRsByTxHash(hex.EncodeToString(txHash), hex.EncodeToString(scr1))
					if tc.fault != "" && len(tc.history.ReceiptsHash) == 0 {
						require.ErrorIs(t, err, errCannotLoadContractResults)
						require.Nil(t, scrs)
						errorText = err.Error()
					} else {
						require.NoError(t, err)
						if len(tc.wantReads) > 0 && tc.history.ReceiptsHash == nil {
							require.Len(t, scrs, 2)
						} else {
							require.Empty(t, scrs)
						}
						require.NotNil(t, scrs)
					}
					payload = scrs
				} else {
					tx := &transaction.ApiTransactionResult{Hash: hex.EncodeToString(txHash), Epoch: epoch, Round: tc.round, Status: transaction.TxStatusSuccess}
					if tc.failed {
						if len(tc.history.ReceiptsHash) > 0 {
							tx.Status = transaction.TxStatusFail
						} else {
							// An ordinary move-balance result returning the same value
							// through the reversed participant pair derives "fail".
							tx.Tx = &transaction.Transaction{Value: big.NewInt(13), SndAddr: sender, RcvAddr: receiver}
							tx.Sender, tx.Receiver = hex.EncodeToString(sender), hex.EncodeToString(receiver)
							tx.Value = "13"
						}
					}
					err := arp.putResultsInTransaction(txHash, tx, epoch, tc.round)
					if tc.fault != "" {
						if len(tc.history.ReceiptsHash) > 0 {
							require.ErrorIs(t, err, errCannotLoadReceipts)
						} else {
							require.ErrorIs(t, err, errCannotLoadContractResults)
						}
						errorText = err.Error()
						require.Nil(t, tx.Receipt)
						require.Empty(t, tx.SmartContractResults)
					} else {
						require.NoError(t, err)
						if tc.failed {
							require.Equal(t, transaction.TxStatusFail, tx.Status)
						} else {
							require.Equal(t, transaction.TxStatusSuccess, tx.Status)
						}
						if tc.history != nil && len(tc.history.ReceiptsHash) > 0 {
							require.NotNil(t, tx.Receipt)
							require.Equal(t, hex.EncodeToString(txHash), tx.Receipt.TxHash)
							require.Equal(t, rec.Value, tx.Receipt.Value)
						} else if len(tc.wantReads) > 0 {
							require.Len(t, tx.SmartContractResults, 2)
							require.Equal(t, hex.EncodeToString(scr1), tx.SmartContractResults[0].Hash)
							require.Equal(t, hex.EncodeToString(result.PrevTxHash), tx.SmartContractResults[0].PrevTxHash)
							require.Equal(t, hex.EncodeToString(txHash), tx.SmartContractResults[0].OriginalTxHash)
							require.Equal(t, hex.EncodeToString(scr2), tx.SmartContractResults[1].Hash)
							require.Equal(t, hex.EncodeToString(scr1), tx.SmartContractResults[1].PrevTxHash)
							if tc.withLogs {
								require.Equal(t, logs, tx.SmartContractResults[0].Logs)
							}
						} else {
							require.Nil(t, tx.Receipt)
							require.Empty(t, tx.SmartContractResults)
						}
					}
					if tc.withLogs {
						require.Equal(t, logs, tx.Logs)
					} else {
						require.Nil(t, tx.Logs)
					}
					payload = tx
				}
				wire, err := json.Marshal(payload)
				require.NoError(t, err)
				return append([]byte(errorText+"\n"), wire...), reads, logReads
			}
			for _, dedicated := range []bool{false, true} {
				t.Run(fmt.Sprintf("dedicated=%t", dedicated), func(t *testing.T) {
					got, gotReads, gotLogs := run(dedicated)
					sp218CheckNativeGolden(t, got)
					expectedReads := tc.wantReads
					if dedicated && tc.history != nil && len(tc.history.ReceiptsHash) > 0 {
						expectedReads = nil
					}
					require.Equal(t, expectedReads, gotReads)
					var expectedLogs []string
					if !dedicated {
						expectedLogs = append(expectedLogs, fmt.Sprintf("%s/%d", txHash, epoch))
					}
					for _, read := range expectedReads {
						if tc.fault == "" && read.key != string(recHash) {
							expectedLogs = append(expectedLogs, fmt.Sprintf("%s/%d", read.key, read.epoch))
						}
					}
					require.Equal(t, expectedLogs, gotLogs)
				})
			}
		})
	}
}
