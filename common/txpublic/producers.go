package txpublic

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
)

// TopicSource names a public ordinary native field role, not its value, a
// release schema field, a logical codec, or disclosure permission.
type TopicSource struct {
	Role, Multiplicity string
}

// MetadataEventProducer describes the actual ordinary metadata event owner and
// source shape. It is scoped to the same eight native metadata producers as
// esdtmetadata.NativeProducers; it is not the complete native event catalogue.
type MetadataEventProducer struct {
	Operation, ProducerSymbol, EmitterSymbol, EntryOwnerSymbol, OutputAppendOwnerSymbol, NativeEntry string
	AddressSource, AmountSource                                                                      string
	TopicPrefix, AdditionalTopics                                                                    []TopicSource
	NativeDataSource                                                                                 string
}

const (
	entryOwner        = "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.newEntryForESDT"
	entryType         = "github.com/multiversx/mx-chain-vm-common-go.LogEntry"
	outputAppendOwner = "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.addESDTEntryInVMOutput"
	// LogPersistenceOwner is the actual existing native LogEntry -> Event
	// projection owner, not proof that a particular event was persisted.
	LogPersistenceOwner = "github.com/multiversx/mx-chain-go/process/transactionLog.(*txLogProcessor).SaveLog"
)

// MetadataEventProducers returns only source-backed ordinary emitter facts.
// It preserves the native operation identities from the metadata source owner.
func MetadataEventProducers() [8]MetadataEventProducer {
	shape := map[string]TopicSource{
		core.BuiltInFunctionESDTNFTCreate:           {"serialized-native-esdt-record", "one"},
		core.ESDTMetaDataRecreate:                   {"serialized-native-esdt-record", "one"},
		core.ESDTMetaDataUpdate:                     {"serialized-native-esdt-record", "one"},
		core.ESDTModifyRoyalties:                    {"native-royalty-bytes", "one"},
		core.BuiltInFunctionESDTNFTUpdateAttributes: {"native-attribute-bytes", "one"},
		core.BuiltInFunctionESDTNFTAddURI:           {"native-uri-bytes", "ordered-repeated"},
		core.ESDTSetNewURIs:                         {"native-uri-bytes", "ordered-repeated"},
	}
	var out [8]MetadataEventProducer
	for i, producer := range esdtmetadata.NativeProducers() {
		entry := MetadataEventProducer{Operation: producer.Operation, ProducerSymbol: producer.OwnerSymbol, EmitterSymbol: producer.OwnerSymbol,
			EntryOwnerSymbol: entryOwner, OutputAppendOwnerSymbol: outputAppendOwner, NativeEntry: entryType, AddressSource: "ordinary-emitter-address",
			AmountSource: "ordinary-zero-metadata-event-amount", NativeDataSource: "not-set-by-native-entry-owner",
			TopicPrefix: []TopicSource{{"token-identifier", "one"}, {"native-nonce-magnitude", "one"}, {"native-amount-magnitude", "one"}}}
		if producer.Operation == core.BuiltInFunctionESDTNFTCreate {
			entry.AmountSource = "ordinary-created-quantity"
			entry.EmitterSymbol = "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.(*esdtNFTCreate).processBuiltinFunction"
		}
		if extra, ok := shape[producer.Operation]; ok {
			entry.AdditionalTopics = []TopicSource{extra}
		}
		out[i] = entry
	}
	return out
}

// ReceiptProducer describes the direct ordinary shard receipt source fields.
// Source labels are not values, accounting results, or a DRWA receipt policy.
type ReceiptProducer struct {
	ProducerSymbol, NativeDTO         string
	ValueSource, SenderSource         string
	DataSource, TransactionHashSource string
}

// OrdinaryShardReceiptProducers covers the two direct ordinary shard
// transaction receipt constructors. It excludes DRWA-specific receipts.
func OrdinaryShardReceiptProducers() [2]ReceiptProducer {
	const native = "github.com/multiversx/mx-chain-core-go/data/receipt.Receipt"
	const owner = "github.com/multiversx/mx-chain-go/process/transaction.(*txProcessor)."
	return [2]ReceiptProducer{
		{owner + "executingFailedTransaction", native, "ordinary-transaction-fee", "ordinary-transaction-sender", "ordinary-error-text", "ordinary-transaction-hash"},
		{owner + "createReceiptWithReturnedGas", native, "ordinary-returned-gas-value", "ordinary-fee-payer-address", "ordinary-refund-message", "ordinary-transaction-hash"},
	}
}
