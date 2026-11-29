package drwa

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon"
)

// The outcome vector of the transaction projection over EVERY byte limit
// from zero to past the limit at which the read succeeds - for the two
// surviving single-guard mutants of the Claude audit of SP2-22 (finding
// TA-SP2-22-S133156C-1):
//   - P24, the identity budget: `len(id) == 0 || len(id) > remaining` without
//     its second half, in the loop over the committed hash, the origin and
//     the expected root;
//   - P23, the lookup-key budget: `len(miniBlockHash) > payloadLimit` removed
//     from the check of the two lookup keys.
//
// For each limit the vector records the error, whether a result came back,
// and the work done before the answer: the reader's hasher calls, its decode
// calls, its proof callbacks and the two storers' reads. The digest of the
// whole vector is logged. Run on the code and on each mutant (evidence
// record), equal digests mean no limit in this set distinguishes the mutant
// by outcome or by any of those counts.
//
// The set reaches each mutated condition with its removed half TRUE: the
// test counts the limits below the three identities' total (P24: some
// identity is longer than what remains) and the limits at which the
// identities and the witness fit but the miniblock key does not (P23), and
// requires both counts to be positive.
func TestQualSP222ProjectionBudgetOutcomeVector(t *testing.T) {
	record := sha256.New()
	var full, identities, witness, miniLen, txLen int
	reachP24, reachP23, succeeded := 0, 0, 0
	for limit := 0; ; limit++ {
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
		h := &block.HeaderV3{}
		require.NoError(t, h.Unmarshal(f.w.Account.Header))
		h.ExecutionResults[0].MiniBlockHeaders = headers
		f.w.Account.Header = f.encode(t, h)
		f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		f.metas[0].ShardInfo[0].ShardMiniBlockHeaders = append([]block.MiniBlockHeader(nil), headers...)
		f.rechain(t)
		origin := f.hash(f.w.Account.ExecutedHeader)
		root, err := f.s.RootHash()
		require.NoError(t, err)
		if limit == 0 {
			identities = len(f.bHash) + len(origin) + len(root)
			witness = f.limit - f.budget
			miniLen, txLen = len(miniHash), len(txHash)
			full = witness + identities + miniLen + txLen + len(miniRaw) + len(txRaw)
		}
		if limit > full+2 {
			break
		}
		reads := 0
		source := &qualSCRPayloadStorage{
			mini:         &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { reads++; return miniRaw, nil }},
			transactions: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { reads++; return txRaw, nil }},
		}
		hasher := &qualSP222RewritingHasher{Hasher: f.reader.accounts.args.Hasher}
		f.reader.accounts.args.Hasher = hasher
		decoder := &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller, armed: true,
			from: []byte("never present in any buffer of this read")}
		f.reader.accounts.args.Marshaller = decoder
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}

		gotMini, gotTx, readErr := f.reader.readProducerNativeTransactionProjection(source, coordinator,
			f.bHash, origin, root, miniHash, txHash, f.producer, f.consumer, 0, 0, f.w, limit)
		fmt.Fprintf(record, "%d|%v|%v|%d|%d|%d|%d\n", limit, readErr, gotMini != nil && gotTx != nil, hasher.calls, decoder.calls, proofCalls, reads)
		if readErr == nil {
			succeeded++
		}
		if limit < identities {
			reachP24++
		}
		if limit >= identities+witness && limit < identities+witness+miniLen {
			reachP23++
		}
	}
	require.Positive(t, reachP24, "limits at which an identity is longer than what remains")
	require.Positive(t, reachP23, "limits at which the identities and the witness fit and the miniblock key does not")
	require.Positive(t, succeeded, "the read succeeds at the top of the range")
	t.Logf("SP2-22_BUDGET_VECTOR limits 0..%d (identities %d, witness %d, keys %d+%d): %d reach P24's removed half, %d reach P23's, %d succeed; digest %x",
		full+2, identities, witness, miniLen, txLen, reachP24, reachP23, succeeded, record.Sum(nil))
}

// The same vector over identities and lookup keys of OTHER lengths than the
// hasher's size (Lane S's second reading: the equivalence of P23 and P24 is
// argued for any length): each of the five - committed hash, origin, expected
// root, miniblock key, transaction key - in turn at lengths 1, 31, 33 and
// 1,000, with every byte limit from -2 to past the total of the altered
// input's own boundaries, and the limits -1,000 and the full limit. Such
// inputs are refused by the code (another length is not the hasher's size);
// the vector records how and with what work.
func TestQualSP222ProjectionBudgetOutcomeVectorForOtherLengths(t *testing.T) {
	record := sha256.New()
	inputs, reachP24, reachP23 := 0, 0, 0
	for which := 0; which < 5; which++ {
		for _, length := range []int{1, 31, 33, 1000} {
			var limits []int
			for limit := -2; ; limit++ {
				f := newCanonicalTestFixture(t, 1, 0)
				coordinator := &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: f.producer}
				origin := f.hash(f.w.Account.ExecutedHeader)
				root, err := f.s.RootHash()
				require.NoError(t, err)
				ids := [][]byte{bytes.Clone(f.bHash), bytes.Clone(origin), bytes.Clone(root), f.hash([]byte("miniblock key")), f.hash([]byte("transaction key"))}
				ids[which] = bytes.Repeat([]byte{0x5a}, length)
				identities := len(ids[0]) + len(ids[1]) + len(ids[2])
				witness := f.limit - f.budget
				top := identities + witness + len(ids[3]) + len(ids[4]) + 4
				if limits == nil {
					limits = []int{-1000, top + 1000}
				}
				if limit > top {
					break
				}
				reads := 0
				source := &qualSCRPayloadStorage{
					mini:         &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { reads++; return []byte("m"), nil }},
					transactions: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { reads++; return []byte("t"), nil }},
				}
				hasher := &qualSP222RewritingHasher{Hasher: f.reader.accounts.args.Hasher}
				f.reader.accounts.args.Hasher = hasher
				decoder := &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller, armed: true,
					from: []byte("never present in any buffer of this read")}
				f.reader.accounts.args.Marshaller = decoder
				proofCalls := 0
				f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
				for _, l := range append([]int{limit}, limits...) {
					hasher.calls, decoder.calls, proofCalls, reads = 0, 0, 0, 0
					gotMini, gotTx, readErr := f.reader.readProducerNativeTransactionProjection(source, coordinator,
						ids[0], ids[1], ids[2], ids[3], ids[4], f.producer, f.consumer, 0, 0, f.w, l)
					fmt.Fprintf(record, "%d|%d|%d|%v|%v|%d|%d|%d|%d\n", which, length, l, readErr, gotMini != nil && gotTx != nil,
						hasher.calls, decoder.calls, proofCalls, reads)
					require.Error(t, readErr, "an input of another length is never accepted")
					inputs++
					if l >= 0 && l < identities {
						reachP24++
					}
					if l >= identities+witness && l < identities+witness+len(ids[3]) {
						reachP23++
					}
				}
				limits = []int{}
			}
		}
	}
	require.Positive(t, reachP24)
	require.Positive(t, reachP23)
	t.Logf("SP2-22_BUDGET_VECTOR_LENGTHS %d inputs (five inputs x lengths 1, 31, 33, 1000 x limits): %d reach P24's removed half, %d reach P23's; digest %x",
		inputs, reachP24, reachP23, record.Sum(nil))
}
