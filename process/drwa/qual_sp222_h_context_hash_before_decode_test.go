package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// The context read (readBoundedContext) and the order of hash and decode for
// the two headers it binds at its entry: the consumer header to the committed
// hash, the executed header to the origin. Two stories, each with a matching
// alternative, each through the standing sweep in its "must refuse" mode: the
// undisturbed read is refused, and no decode call's rewrite may turn it into
// an answer.
//
//   - The EXECUTED header (through the transaction projection): the carrying
//     header's result for the origin claims another epoch than the executed
//     header has - the two do not agree and the read refuses. The rewrite
//     turns the executed header into the same header with the claimed epoch.
//   - The CONSUMER header (through the shard-to-shard SCR observation): the
//     consuming block does not reference the miniblock - the observation is
//     refused. The rewrite turns the reference the block does hold into the
//     miniblock's.
func TestQualSP222ContextBindsItsEntryHeadersToTheBytesItDecodes(t *testing.T) {
	qualSweepDecodeRewrites(t, "executed header, through the transaction projection", true,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f := newCanonicalTestFixture(t, 1, 0)
			coordinator := &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: f.producer}
			tx := &transaction.Transaction{Nonce: 17, Value: big.NewInt(0), Signature: []byte{1},
				SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), GasLimit: 120000}
			txRaw := f.encode(t, tx)
			txHash := f.hash(txRaw)
			mini := &block.MiniBlock{Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer, TxHashes: [][]byte{txHash}}
			miniRaw := f.encode(t, mini)
			miniHash := f.hash(miniRaw)
			headers := []block.MiniBlockHeader{{Hash: miniHash, TxCount: 1, Type: block.TxBlock, SenderShardID: f.producer, ReceiverShardID: f.consumer}}

			executed := &block.HeaderV3{}
			require.NoError(t, executed.Unmarshal(f.w.Account.ExecutedHeader))
			claimed := *executed
			claimed.Epoch = executed.Epoch + 1
			rewritten := f.encode(t, &claimed)
			require.Len(t, rewritten, len(f.w.Account.ExecutedHeader))

			h := &block.HeaderV3{}
			require.NoError(t, h.Unmarshal(f.w.Account.Header))
			h.ExecutionResults[0].MiniBlockHeaders = headers
			// The carrying header's result names the origin and claims the
			// OTHER epoch for it.
			h.ExecutionResults[0].BaseExecutionResult.HeaderEpoch = claimed.Epoch
			f.w.Account.Header = f.encode(t, h)
			f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
			f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
			f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = append([]block.MiniBlockHeader(nil), headers...)
			f.rechain(t)

			origin := f.hash(f.w.Account.ExecutedHeader)
			root, err := f.s.RootHash()
			require.NoError(t, err)
			source := &qualSCRPayloadStorage{
				mini:         &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return miniRaw, nil }},
				transactions: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return txRaw, nil }},
			}
			byteLimit := f.limit - f.budget + len(f.bHash) + len(origin) + len(root) + len(miniHash) + len(txHash) + len(miniRaw) + len(txRaw)
			from := bytes.Clone(f.w.Account.ExecutedHeader)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					gotMini, gotTx, readErr := f.reader.readProducerNativeTransactionProjection(source, coordinator,
						f.bHash, origin, root, miniHash, txHash, f.producer, f.consumer, 0, 0, f.w, byteLimit)
					return []interface{}{gotMini, gotTx}, readErr
				},
				Rewrites: []qualDecodeRewrite{{Name: "the executed header with the claimed epoch", From: from, To: rewritten}},
			}
		})

	qualSweepDecodeRewrites(t, "consumer header, through the shard-to-shard SCR observation", true,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f := newQualNativeCarrierFixture(t)
			origin := bytes.Clone(f.items[0].candidate.origin)
			miniHash := f.hash(f.miniBlockRaw)
			other := bytes.Clone(miniHash)
			other[0] ^= 0xff
			found := 0
			for _, reference := range f.proposalReferences {
				if bytes.Equal(reference.GetHash(), miniHash) {
					require.NoError(t, reference.SetHash(bytes.Clone(other)))
					found++
				}
			}
			require.Equal(t, 1, found, "the consuming block referenced the miniblock once")
			f.reseal(t)
			limit := f.carrierLimit()
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			f.r.codec.marshaller = wrap(f.r.codec.marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return f.r.readNativeSCRObservation(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, f.miniBlockRaw, f.scrRaw, limit)
				},
				Rewrites: []qualDecodeRewrite{{Name: "the consuming block's reference turned into the miniblock's", From: other, To: miniHash}},
			}
		})
}
