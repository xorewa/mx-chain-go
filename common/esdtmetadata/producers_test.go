package esdtmetadata_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryNativeProducers(t *testing.T) {
	// Independent source-derived operation and field census. These are native
	// public metadata names only, not accepted DRWA operations or schema IDs.
	want := map[string][]esdtmetadata.Field{
		"ESDTNFTCreate":           {"Name", "Creator", "Royalties", "Hash", "Attributes", "URIs"},
		"ESDTMetaDataRecreate":    {"Name", "Creator", "Royalties", "Hash", "Attributes", "URIs"},
		"ESDTMetaDataUpdate":      {"Name", "Creator", "Royalties", "Hash", "Attributes", "URIs"},
		"ESDTModifyCreator":       {"Creator"},
		"ESDTModifyRoyalties":     {"Royalties"},
		"ESDTNFTUpdateAttributes": {"Attributes"},
		"ESDTNFTAddURI":           {"URIs"},
		"ESDTSetNewURIs":          {"URIs"},
	}
	producers := esdtmetadata.NativeProducers()
	seen := make(map[string][]esdtmetadata.Field, len(producers))
	for _, producer := range producers {
		require.NotContains(t, seen, producer.Operation)
		require.NotEmpty(t, producer.OwnerSymbol)
		seen[producer.Operation] = producer.Fields
	}
	require.Equal(t, want, seen)
	first := producers[0].Fields[0]
	producers[0].Fields[0] = "detached"
	require.Equal(t, first, esdtmetadata.NativeProducers()[0].Fields[0])
	require.Equal(t, first, producers[1].Fields[0])
}
