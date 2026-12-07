package txpublic_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/common/txpublic"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryMetadataEventSourceCatalogue(t *testing.T) {
	// Independently source-checked role table; no event values or native
	// operations are executed by this detached ordinary catalogue test.
	want := map[string][]txpublic.TopicSource{
		"ESDTNFTCreate":           {{Role: "serialized-native-esdt-record", Multiplicity: "one"}},
		"ESDTMetaDataRecreate":    {{Role: "serialized-native-esdt-record", Multiplicity: "one"}},
		"ESDTMetaDataUpdate":      {{Role: "serialized-native-esdt-record", Multiplicity: "one"}},
		"ESDTModifyCreator":       nil,
		"ESDTModifyRoyalties":     {{Role: "native-royalty-bytes", Multiplicity: "one"}},
		"ESDTNFTUpdateAttributes": {{Role: "native-attribute-bytes", Multiplicity: "one"}},
		"ESDTNFTAddURI":           {{Role: "native-uri-bytes", Multiplicity: "ordered-repeated"}},
		"ESDTSetNewURIs":          {{Role: "native-uri-bytes", Multiplicity: "ordered-repeated"}},
	}
	producers := esdtmetadata.NativeProducers()
	events := txpublic.MetadataEventProducers()
	for i, event := range events {
		require.Equal(t, producers[i].Operation, event.Operation)
		require.Equal(t, producers[i].OwnerSymbol, event.ProducerSymbol)
		require.Contains(t, want, event.Operation)
		require.Equal(t, want[event.Operation], event.AdditionalTopics)
		require.Equal(t, []txpublic.TopicSource{{Role: "token-identifier", Multiplicity: "one"}, {Role: "native-nonce-magnitude", Multiplicity: "one"}, {Role: "native-amount-magnitude", Multiplicity: "one"}}, event.TopicPrefix)
		require.Equal(t, "ordinary-emitter-address", event.AddressSource)
		require.Equal(t, "not-set-by-native-entry-owner", event.NativeDataSource)
		require.Equal(t, "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.newEntryForESDT", event.EntryOwnerSymbol)
		require.Equal(t, "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.addESDTEntryInVMOutput", event.OutputAppendOwnerSymbol)
		if event.Operation == "ESDTNFTCreate" {
			require.Equal(t, "ordinary-created-quantity", event.AmountSource)
			require.Equal(t, "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.(*esdtNFTCreate).processBuiltinFunction", event.EmitterSymbol)
		} else {
			require.Equal(t, "ordinary-zero-metadata-event-amount", event.AmountSource)
			require.Equal(t, event.ProducerSymbol, event.EmitterSymbol)
		}
	}
	events[0].TopicPrefix[0].Role = "detached"
	events[0].AdditionalTopics[0].Role = "detached"
	require.Equal(t, "token-identifier", txpublic.MetadataEventProducers()[0].TopicPrefix[0].Role)
	require.Equal(t, "serialized-native-esdt-record", txpublic.MetadataEventProducers()[0].AdditionalTopics[0].Role)
}

func TestQualM8OrdinaryShardReceiptSourceCatalogue(t *testing.T) {
	producers := txpublic.OrdinaryShardReceiptProducers()
	require.Equal(t, "github.com/multiversx/mx-chain-go/process/transaction.(*txProcessor).executingFailedTransaction", producers[0].ProducerSymbol)
	require.Equal(t, "ordinary-transaction-fee", producers[0].ValueSource)
	require.Equal(t, "ordinary-transaction-sender", producers[0].SenderSource)
	require.Equal(t, "ordinary-error-text", producers[0].DataSource)
	require.Equal(t, "github.com/multiversx/mx-chain-go/process/transaction.(*txProcessor).createReceiptWithReturnedGas", producers[1].ProducerSymbol)
	require.Equal(t, "ordinary-returned-gas-value", producers[1].ValueSource)
	require.Equal(t, "ordinary-fee-payer-address", producers[1].SenderSource)
	require.Equal(t, "ordinary-refund-message", producers[1].DataSource)
	for _, p := range producers {
		require.Equal(t, "github.com/multiversx/mx-chain-core-go/data/receipt.Receipt", p.NativeDTO)
		require.Equal(t, "ordinary-transaction-hash", p.TransactionHashSource)
	}
}
