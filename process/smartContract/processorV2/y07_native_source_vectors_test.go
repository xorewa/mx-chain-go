package processorV2

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// These are the reviewed transport_r2 vectors. The third frame probes only
// the upstream integrity bound; its nonempty fifth item is not admissible.
func TestY07NativeSourceTransportVectors(t *testing.T) {
	var rows []struct {
		Name               string `json:"name"`
		OriginalTxProtoHex string `json:"original_tx_proto_hex"`
		OriginalHash       string `json:"original_hash"`
		EnvelopeHex        string `json:"envelope_hex"`
		Leg                uint64 `json:"leg"`
		SCRProtoHex        string `json:"scr_proto_hex"`
	}
	raw, err := os.ReadFile("testdata/transport_vectors_r2.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rows))
	require.Len(t, rows, 3)
	decode := func(s string) []byte { b, e := hex.DecodeString(s); require.NoError(t, e); return b }
	for i, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			original := &transaction.Transaction{}
			require.NoError(t, original.Unmarshal(decode(row.OriginalTxProtoHex)))
			result := nativeDirectFTSourceResult(original, decode(row.OriginalHash), decode(row.EnvelopeHex), row.Leg)
			require.NoError(t, result.CheckIntegrity())
			wire, e := result.Marshal()
			require.NoError(t, e)
			if i < 2 {
				require.Equal(t, decode(row.SCRProtoHex), wire)
			}
			if i == 2 {
				expected := &smartContractResult.SmartContractResult{}
				require.NoError(t, expected.Unmarshal(decode(row.SCRProtoHex)))
				require.NoError(t, expected.CheckIntegrity())
			}
		})
	}
}
