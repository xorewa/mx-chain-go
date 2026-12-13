package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The prior/next transition below is structural input to the origin component.
// The real all-shard ACK, currentization and issuance-fence owner is still owed.
func TestQualX57F0928PreparedOriginBinding(t *testing.T) {
	for _, preserve := range []bool{false, true} {
		name := "burn-and-retire"
		if preserve {
			name = "preserve-and-close"
		}
		t.Run(name, func(t *testing.T) {
			w := qualOwnedSupplyNewPlan(t, core.Fungible, preserve)
			w.begin(t)
			mint := w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{5})
			require.NoError(t, w.supply(t, mint, 0, big.NewInt(5)))
			w.refresh(t)
			codec := w.reader.current.current.codec
			shard := w.args.ShardCoordinator.SelfId()
			writer, err := NewSupplyEvidenceWriter(codec, w.reader.records, shard)
			require.NoError(t, err)
			view := lifecycleReadView{token: bytes.Clone(w.token), cebEpoch: 1, cebHash: bytes.Clone(w.setup.hash),
				supplyOrigin: bytes.Clone(w.origin), supplyOriginShard: shard, tokenType: uint32(core.Fungible),
				activation: "Active", lifecycle: "REQUALIFYING", closurePlan: []byte(name)}
			old := requalificationHead{token: bytes.Clone(w.token), action: []byte("SYNTHETIC localnet action"),
				sourceEpoch: 1, sourceHash: bytes.Clone(w.setup.hash), generation: 2, phase: "DRAINED"}
			next := old
			next.phase = "PREPARED"
			require.NoError(t, writer.AttestPrepared(view, old, next))
			b := SupplyEvidenceBinding{Token: w.token, CEBEpoch: 1, CEBHash: w.setup.hash,
				Action: old.action, Closure: 2, OriginShard: shard}
			encoded, err := b.encode(codec)
			require.NoError(t, err)
			key := append([]byte(supplyEvidencePrefix), codec.hasher.Compute(string(encoded))...)
			item := w.read(t, key)
			supplyKey, _ := qualSetupKeys()
			rawSupply := w.read(t, supplyKey)
			got, err := decodeVerifiedSupplyEvidence(codec, codec.hasher.Compute(string(encoded)), item)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(5), got.CumulativeIssued)
			require.Equal(t, codec.hasher.Compute(string(rawSupply)), got.SupplyStateHash)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := w.db.JournalLen()
			for label, change := range map[string]func(*requalificationHead, *requalificationHead){
				"not drained":      func(o, n *requalificationHead) { o.phase = "CLOSED" },
				"not prepared":     func(o, n *requalificationHead) { n.phase = "READY" },
				"other generation": func(o, n *requalificationHead) { n.generation++ },
				"other action":     func(o, n *requalificationHead) { n.action = []byte("other action") },
				"other token":      func(o, n *requalificationHead) { n.token = []byte("OTHER-abcdef") },
				"other CEB":        func(o, n *requalificationHead) { n.sourceHash = bytes.Repeat([]byte{0x42}, len(n.sourceHash)) },
				"other epoch":      func(o, n *requalificationHead) { n.sourceEpoch++ },
				"admin step":       func(o, n *requalificationHead) { n.step = 1 },
			} {
				t.Run(label, func(t *testing.T) {
					o, n := old, next
					change(&o, &n)
					require.ErrorIs(t, writer.AttestPrepared(view, o, n), errSupplyEvidence)
					actual, e := w.db.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, actual)
					require.Equal(t, journal, w.db.JournalLen())
				})
			}
		})
	}
}
