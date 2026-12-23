//go:build drwa_gas_measurement_qualification

package processorV2

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
)

var y07BoundaryHash []byte

// The reviewed maximal vector is the largest admissible plain FT envelope
// with an empty fifth field. This isolated encode/hash/export component does
// not replace the shared-state source debit and V2 finish measurement.
func BenchmarkY07SourceEnvelopeBoundary(b *testing.B) {
	raw, err := os.ReadFile("testdata/transport_vectors_r2.json")
	if err != nil {
		b.Fatal(err)
	}
	var vectors []struct {
		Name               string `json:"name"`
		OriginalTxProtoHex string `json:"original_tx_proto_hex"`
		OriginalHash       string `json:"original_hash"`
		EnvelopeHex        string `json:"envelope_hex"`
	}
	if err = json.Unmarshal(raw, &vectors); err != nil {
		b.Fatal(err)
	}
	for _, row := range vectors[:2] {
		b.Run(row.Name, func(b *testing.B) {
			decode := func(s string) []byte {
				v, e := hex.DecodeString(s)
				if e != nil {
					b.Fatal(e)
				}
				return v
			}
			original := &transaction.Transaction{}
			if e := original.Unmarshal(decode(row.OriginalTxProtoHex)); e != nil {
				b.Fatal(e)
			}
			txHash, envelope := decode(row.OriginalHash), decode(row.EnvelopeHex)
			if row.Name == "maximal" && len(envelope) != 570 {
				b.Fatalf("maximal admissible envelope bytes=%d", len(envelope))
			}
			if row.Name == "minimal" && len(envelope) != 456 {
				b.Fatalf("minimal envelope bytes=%d", len(envelope))
			}
			mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			b.SetBytes(int64(len(envelope)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result := nativeDirectFTSourceResult(original, txHash, envelope, 590) // TEST ONLY leg
				if e := result.CheckIntegrity(); e != nil {
					b.Fatal(e)
				}
				if _, e := result.Marshal(); e != nil {
					b.Fatal(e)
				}
				hash, e := core.CalculateHash(mar, hasher, result)
				if e != nil {
					b.Fatal(e)
				}
				y07BoundaryHash = hash
			}
		})
	}
}
