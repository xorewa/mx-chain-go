package transactionAPI

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/node/filters"
	"github.com/multiversx/mx-chain-go/sharding"
)

type apiTransactionResultsProcessor struct {
	txUnmarshaller         *txUnmarshaller
	addressPubKeyConverter core.PubkeyConverter
	historyRepository      dblookupext.HistoryRepository
	storageService         dataRetriever.StorageService
	marshalizer            marshal.Marshalizer
	dataFieldParser        DataFieldParser
	shardCoordinator       sharding.Coordinator
	refundDetector         *refundDetector
	logsFacade             LogsFacade
	enableRoundsHandler    common.EnableRoundsHandler
}

func newAPITransactionResultProcessor(
	addressPubKeyConverter core.PubkeyConverter,
	historyRepository dblookupext.HistoryRepository,
	storageService dataRetriever.StorageService,
	marshalizer marshal.Marshalizer,
	txUnmarshaller *txUnmarshaller,
	logsFacade LogsFacade,
	shardCoordinator sharding.Coordinator,
	dataFieldParser DataFieldParser,
	enableRoundsHandler common.EnableRoundsHandler,
) *apiTransactionResultsProcessor {
	refundDetector := NewRefundDetector()

	return &apiTransactionResultsProcessor{
		txUnmarshaller:         txUnmarshaller,
		addressPubKeyConverter: addressPubKeyConverter,
		historyRepository:      historyRepository,
		storageService:         storageService,
		marshalizer:            marshalizer,
		shardCoordinator:       shardCoordinator,
		refundDetector:         refundDetector,
		logsFacade:             logsFacade,
		dataFieldParser:        dataFieldParser,
		enableRoundsHandler:    enableRoundsHandler,
	}
}

func (arp *apiTransactionResultsProcessor) putResultsInTransaction(hash []byte, tx *transaction.ApiTransactionResult, epoch uint32, round uint64) error {
	// TODO: Note that the following call produces an effect even if the function "putResultsInTransaction" results in an error.
	// TODO: Refactor this package to use less functions with side-effects.
	arp.loadLogsIntoTransaction(hash, tx, epoch)

	resultsHashes, err := arp.historyRepository.GetResultsHashesByTxHash(hash, epoch)
	if err != nil {
		// It's perfectly normal to have transactions without SCRs.
		if errors.Is(err, dblookupext.ErrNotFoundInStorage) {
			return nil
		}
		return err
	}

	if len(resultsHashes.ReceiptsHash) > 0 {
		return arp.putReceiptInTransaction(tx, resultsHashes.ReceiptsHash, epoch, round)
	}

	return arp.putSmartContractResultsInTransaction(tx, resultsHashes.ScResultsHashesAndEpoch)
}

func (arp *apiTransactionResultsProcessor) putReceiptInTransaction(tx *transaction.ApiTransactionResult, receiptHash []byte, epoch uint32, round uint64) error {
	record, err := arp.getReceiptFromStorage(receiptHash, epoch, round)
	if err != nil {
		return fmt.Errorf("%w: %v, hash = %s", errCannotLoadReceipts, err, hex.EncodeToString(receiptHash))
	}

	tx.Receipt = record.value
	return nil
}

// getReceiptFromStorage retains the original native round-based unit
// selection and the native receipt decoder. The receipt's TxHash and lookup
// key remain distinct; the amount and value meaning are not promoted.
func (arp *apiTransactionResultsProcessor) getReceiptFromStorage(hash []byte, epoch uint32, round uint64) (nativeResultRead[*transaction.ApiReceipt], error) {
	location, raw, err := arp.readNativeResultAt(arp.getReceiptsStorerUnitType(round), hash, epoch)
	if err != nil {
		return nativeResultRead[*transaction.ApiReceipt]{}, err
	}
	receipt, err := arp.txUnmarshaller.unmarshalReceipt(raw)
	if err != nil {
		return nativeResultRead[*transaction.ApiReceipt]{}, err
	}
	return nativeResultRead[*transaction.ApiReceipt]{location: location, value: receipt}, nil
}

func (arp *apiTransactionResultsProcessor) getReceiptsStorerUnitType(round uint64) dataRetriever.UnitType {
	if arp.enableRoundsHandler.IsFlagEnabledInRound(common.SupernovaRoundFlag, round) {
		return dataRetriever.ReceiptsUnit
	}
	return dataRetriever.UnsignedTransactionUnit
}

func (arp *apiTransactionResultsProcessor) putSmartContractResultsInTransaction(
	tx *transaction.ApiTransactionResult,
	scrHashesEpoch []*dblookupext.ScResultsHashesAndEpoch,
) error {
	for _, scrHashesE := range scrHashesEpoch {
		scrsAPI, err := arp.getSmartContractResultsInTransactionByHashesAndEpoch(scrHashesE.ScResultsHashes, scrHashesE.Epoch)
		if err != nil {
			return err
		}

		tx.SmartContractResults = append(tx.SmartContractResults, scrsAPI...)
	}

	statusFilters := filters.NewStatusFilters(arp.shardCoordinator.SelfId())
	statusFilters.SetStatusIfIsFailedESDTTransfer(tx)
	statusFilters.SetStatusIfFailedMoveBalanceWithError(tx)
	return nil
}

func (arp *apiTransactionResultsProcessor) getSmartContractResultsInTransactionByHashesAndEpoch(scrsHashes [][]byte, epoch uint32) ([]*transaction.ApiSmartContractResult, error) {
	scrsAPI := make([]*transaction.ApiSmartContractResult, 0, len(scrsHashes))
	for _, scrHash := range scrsHashes {
		record, err := arp.getScrFromStorage(scrHash, epoch)
		if err != nil {
			return nil, fmt.Errorf("%w: %v, hash = %s", errCannotLoadContractResults, err, hex.EncodeToString(scrHash))
		}

		scrAPI := arp.adaptSmartContractResult(record.location.lookupKey, record.value, record.location.epoch)

		arp.loadLogsIntoContractResults(record.location.lookupKey, record.location.epoch, scrAPI)

		scrsAPI = append(scrsAPI, scrAPI)
	}

	return scrsAPI, nil
}

func (arp *apiTransactionResultsProcessor) loadLogsIntoTransaction(hash []byte, tx *transaction.ApiTransactionResult, epoch uint32) {
	var err error

	tx.Logs, err = arp.logsFacade.GetLog(hash, epoch)
	if err != nil {
		log.Trace("loadLogsIntoTransaction()", "hash", hash, "epoch", epoch, "err", err)
	}
}

func (arp *apiTransactionResultsProcessor) loadLogsIntoContractResults(scrHash []byte, epoch uint32, scr *transaction.ApiSmartContractResult) {
	var err error

	scr.Logs, err = arp.logsFacade.GetLog(scrHash, epoch)
	if err != nil {
		log.Trace("loadLogsIntoContractResults()", "hash", scrHash, "epoch", epoch, "err", err)
	}
}

// getScrFromStorage decodes an ordinary result at the existing native
// lookup. Previous/original linkage belongs to the decoded SCR, not the
// requested transaction. An SCR or its value is not a refund or settlement.
func (arp *apiTransactionResultsProcessor) getScrFromStorage(hash []byte, epoch uint32) (nativeResultRead[*smartContractResult.SmartContractResult], error) {
	location, raw, err := arp.readNativeResultAt(dataRetriever.UnsignedTransactionUnit, hash, epoch)
	if err != nil {
		return nativeResultRead[*smartContractResult.SmartContractResult]{}, err
	}
	scr := &smartContractResult.SmartContractResult{}
	if err = arp.marshalizer.Unmarshal(scr, raw); err != nil {
		return nativeResultRead[*smartContractResult.SmartContractResult]{}, err
	}
	return nativeResultRead[*smartContractResult.SmartContractResult]{location: location, value: scr}, nil
}

func (arp *apiTransactionResultsProcessor) adaptSmartContractResult(scrHash []byte, scr *smartContractResult.SmartContractResult, epoch uint32) *transaction.ApiSmartContractResult {
	isRefund := arp.refundDetector.IsRefund(RefundDetectorInput{
		Value:         scr.Value.String(),
		Data:          scr.Data,
		ReturnMessage: string(scr.ReturnMessage),
		GasLimit:      scr.GasLimit,
	})

	apiSCR := &transaction.ApiSmartContractResult{
		Hash:           hex.EncodeToString(scrHash),
		Nonce:          scr.Nonce,
		Value:          scr.Value,
		RelayedValue:   scr.RelayedValue,
		Code:           string(scr.Code),
		Data:           string(scr.Data),
		PrevTxHash:     hex.EncodeToString(scr.PrevTxHash),
		OriginalTxHash: hex.EncodeToString(scr.OriginalTxHash),
		GasLimit:       scr.GasLimit,
		GasPrice:       scr.GasPrice,
		CallType:       scr.CallType,
		CodeMetadata:   string(scr.CodeMetadata),
		ReturnMessage:  string(scr.ReturnMessage),
		IsRefund:       isRefund,
	}

	apiSCR.SndAddr, _ = arp.addressPubKeyConverter.Encode(scr.SndAddr)
	apiSCR.RcvAddr, _ = arp.addressPubKeyConverter.Encode(scr.RcvAddr)
	apiSCR.RelayerAddr, _ = arp.addressPubKeyConverter.Encode(scr.RelayerAddr)
	apiSCR.OriginalSender, _ = arp.addressPubKeyConverter.Encode(scr.OriginalSender)

	res := arp.dataFieldParser.Parse(scr.Data, scr.GetSndAddr(), scr.GetRcvAddr(), arp.shardCoordinator.NumberOfShards(), epoch)
	apiSCR.Operation = res.Operation
	apiSCR.Function = res.Function
	apiSCR.ESDTValues = res.ESDTValues
	apiSCR.Tokens = res.Tokens

	var err error
	apiSCR.Receivers, err = arp.addressPubKeyConverter.EncodeSlice(res.Receivers)
	if err != nil {
		log.Warn("bech32PubkeyConverter.EncodeSlice() failed while encoding apiSCR.Receivers with", "err", err, "hash", scrHash)
	}

	apiSCR.ReceiversShardIDs = res.ReceiversShardID
	apiSCR.IsRelayed = res.IsRelayed

	return apiSCR
}
