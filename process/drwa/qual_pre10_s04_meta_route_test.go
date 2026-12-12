package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The existing unit proof verifier is a labelled oracle, not an authentic
// metachain producer or installed D01 replica. Real account proof verification
// and the exact committed B reference path are exercised by the reader.
func TestQualPre10S04MetaToShardRoute(t *testing.T) {
	disabled := errors.New("labelled activation refuses")
	rejected := errors.New("labelled native proof refuses")
	for _, name := range []string{
		"missing-size-owner", "meta-consumer", "outside-roster", "inactive",
		"no-activation-owner", "no-reference", "too-many-references", "wrong-reference", "wrong-earlier-reference", "wrong-origin",
		"malformed-B", "malformed-S", "malformed-H", "malformed-meta", "unexpected-header-proof",
		"wrong-B", "short-budget", "bad-proof-coordinates", "size", "old-origin",
		"old-carrier", "future-descendant", "epoch-start", "one-descendant",
		"duplicate-header", "unused-header", "wrong-carrier", "wrong-item", "bad-construction", "inactive-meta", "unrelated-meta-ancestry",
		"proof-rejected", "missing-readiness-owner", "missing-set", "native-missing-set",
	} {
		t.Run(name, func(t *testing.T) {
			f := newCanonicalTestFixture(t, core.MetachainShardId, 1)
			ready := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
			f.reader.proofs = ready
			f.reader.activation = func(uint32, uint64) error { return nil }
			sizes := &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool {
				return len(p.GetAggregatedSignature()) > 0
			}}
			root, journal := qualSP224State(t, f.s)
			root = bytes.Clone(root)
			unchanged := func() {
				got, pos := qualSP224State(t, f.s)
				require.Equal(t, root, got)
				require.Equal(t, journal, pos)
			}
			w := cloneCanonicalResultWitness(f.w)
			origin, committed := f.hash(w.Account.ExecutedHeader), bytes.Clone(f.bHash)
			if name == "wrong-earlier-reference" {
				// All three native references overlap the proved chain. The
				// supplied witness order is independent of the committed order.
				consumer := &block.HeaderV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(consumer, w.Consumer))
				consumer.MetaBlockHashes = nil
				for _, raw := range w.MetaHeaders {
					consumer.MetaBlockHashes = append(consumer.MetaBlockHashes, f.hash(raw))
				}
				w.Consumer = f.encode(t, consumer)
				committed = f.hash(w.Consumer)
				w.MetaHeaders[0], w.MetaHeaders[2] = w.MetaHeaders[2], w.MetaHeaders[0]
				w.MetaProofs[0], w.MetaProofs[2] = w.MetaProofs[2], w.MetaProofs[0]
			}
			read := func() ([]byte, error) {
				return f.reader.readMetaToShard(committed, 1, 2, origin, f.originKey, w, 1<<20, sizes)
			}
			control := func() {
				beforeReady, beforeProof := ready.lookups, f.oracle.calls
				got, err := read()
				require.NoError(t, err)
				require.Equal(t, f.expected, got)
				require.Equal(t, 3, ready.lookups-beforeReady)
				require.Equal(t, 3, f.oracle.calls-beforeProof)
				unchanged()
			}
			control()
			reader := *f.reader
			caseW := cloneCanonicalResultWitness(w)
			b := &block.HeaderV3{}
			require.NoError(t, f.r.codec.marshaller.Unmarshal(b, caseW.Consumer))
			argsConsumer, argsShards, limit := uint32(1), uint32(2), 1<<20
			key, expectedOrigin, expectedB := f.originKey, origin, committed
			var checker = sizes
			var want error = ErrInvalidAccountWitness
			switch name {
			case "missing-size-owner":
				checker = nil
			case "meta-consumer":
				argsConsumer = core.MetachainShardId
			case "outside-roster":
				argsShards = 1
			case "inactive":
				reader.activation = func(uint32, uint64) error { return disabled }
				want = disabled
			case "no-activation-owner":
				reader.activation = nil
			case "no-reference":
				b.MetaBlockHashes = nil
			case "too-many-references":
				b.MetaBlockHashes = make([][]byte, process.MaxMetaHeadersAllowedInOneShardBlock+1)
				for i := range b.MetaBlockHashes {
					b.MetaBlockHashes[i] = f.hash([]byte(fmt.Sprintf("labelled reference %d", i)))
				}
				b.MetaBlockHashes[len(b.MetaBlockHashes)-1] = f.hash(caseW.MetaHeaders[2])
			case "wrong-reference", "wrong-earlier-reference":
				b.MetaBlockHashes[0] = f.hash([]byte("unrelated meta reference"))
			case "wrong-origin":
				expectedOrigin = f.hash([]byte("unrelated meta original"))
			case "wrong-B":
				expectedB = f.hash([]byte("unrelated B"))
			case "malformed-B":
				caseW.Consumer = []byte{0xff}
			case "malformed-S":
				caseW.Account.ExecutedHeader = []byte{0xff}
			case "malformed-H":
				caseW.Account.Header = []byte{0xff}
			case "malformed-meta":
				caseW.MetaHeaders[1] = []byte{0xff}
			case "unexpected-header-proof":
				caseW.HeaderProof = bytes.Clone(caseW.MetaProofs[0])
			case "short-budget":
				limit = 1
			case "bad-proof-coordinates":
				p := &block.HeaderProof{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(p, caseW.MetaProofs[0]))
				p.HeaderNonce++
				caseW.MetaProofs[0] = f.encode(t, p)
			case "size":
				checker = &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(data.HeaderProofHandler) bool { return false }}
			case "old-origin":
				// Make both S and its exact carrying result name epoch 2.
				// This is otherwise a coherent native result/witness.
				s := &block.MetaBlockV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(s, caseW.Account.ExecutedHeader))
				s.Epoch = 2
				f.w.Account.ExecutedHeader = f.encode(t, s)
				result := f.metas[0].ExecutionResults[0].ExecutionResult.BaseExecutionResult
				result.HeaderHash, result.HeaderEpoch = f.hash(f.w.Account.ExecutedHeader), 2
				f.w.Account.Header = f.encode(t, f.metas[0])
				f.rechain(t)
				caseW = cloneCanonicalResultWitness(f.w)
				expectedB, expectedOrigin = f.bHash, f.hash(caseW.Account.ExecutedHeader)
			case "old-carrier", "future-descendant", "epoch-start":
				if name == "old-carrier" {
					f.metas[0].Epoch = 2
				}
				if name == "future-descendant" {
					f.metas[2].Epoch = 5
				}
				if name == "epoch-start" {
					f.metas[0].EpochStart.LastFinalizedHeaders = []block.EpochStartShardData{{ShardID: 1}}
				}
				f.w.Account.Header = f.encode(t, f.metas[0])
				f.rechain(t)
				caseW, expectedB = cloneCanonicalResultWitness(f.w), f.bHash
			case "one-descendant":
				caseW.MetaHeaders, caseW.MetaProofs = caseW.MetaHeaders[:2], caseW.MetaProofs[:2]
				b.MetaBlockHashes[0] = f.hash(caseW.MetaHeaders[1])
			case "duplicate-header":
				caseW.MetaHeaders = append(caseW.MetaHeaders, caseW.MetaHeaders[0])
				caseW.MetaProofs = append(caseW.MetaProofs, caseW.MetaProofs[0])
			case "unused-header":
				h := &block.MetaBlockV3{Nonce: 14, Round: 24, Epoch: 4, ChainID: []byte("unit-chain")}
				raw := f.encode(t, h)
				caseW.MetaHeaders = append(caseW.MetaHeaders, raw)
				caseW.MetaProofs = append(caseW.MetaProofs, f.proof(t, h, raw))
			case "wrong-carrier":
				h := &block.MetaBlockV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(h, caseW.Account.Header))
				h.Round++
				caseW.Account.Header = f.encode(t, h)
			case "bad-construction", "unrelated-meta-ancestry":
				if name == "bad-construction" {
					f.metas[2].PrevRandSeed = []byte("different predecessor seed")
				} else {
					f.metas[2].PrevHash = f.hash([]byte("unrelated chain"))
				}
				caseW.MetaHeaders[2] = f.encode(t, f.metas[2])
				caseW.MetaProofs[2] = f.proof(t, f.metas[2], caseW.MetaHeaders[2])
				b.MetaBlockHashes[0] = f.hash(caseW.MetaHeaders[2])
				if name == "bad-construction" {
					// Existing construction oracle has an exact test-local error text.
					prev := f.metas[1]
					constructionErr := reader.validator.IsHeaderConstructionValid(f.metas[2], prev)
					require.EqualError(t, constructionErr, "unit ancestry oracle rejected")
				}
			case "inactive-meta":
				deniedRound := f.metas[1].Round
				reader.activation = func(_ uint32, round uint64) error {
					if round == deniedRound {
						return disabled
					}
					return nil
				}
				want = disabled
			case "wrong-item":
				key = []byte("unrelated protected item")
			case "proof-rejected":
				f.oracle.failure = rejected
				want = rejected
			case "missing-readiness-owner":
				reader.proofs = f.oracle
			case "missing-set":
				ready.ready = vm.ErrDRWAValidatorSetUnavailable
				want = vm.ErrDRWAValidatorSetUnavailable
			case "native-missing-set":
				f.oracle.failure = nodesCoordinator.ErrEpochNodesConfigDoesNotExist
				want = vm.ErrDRWAValidatorSetUnavailable
			}
			if name == "no-reference" || name == "too-many-references" || name == "wrong-reference" || name == "wrong-earlier-reference" || name == "one-descendant" || name == "bad-construction" || name == "unrelated-meta-ancestry" {
				caseW.Consumer = f.encode(t, b)
				expectedB = f.hash(caseW.Consumer)
			}
			beforeReady, beforeProof := ready.lookups, f.oracle.calls
			got, err := reader.readMetaToShard(expectedB, argsConsumer, argsShards, expectedOrigin, key, caseW, limit, checker)
			if name == "bad-construction" {
				require.EqualError(t, err, "unit ancestry oracle rejected")
			} else {
				require.ErrorIs(t, err, want)
			}
			require.Nil(t, got)
			unchanged()
			switch name {
			case "wrong-item":
				require.Equal(t, 3, ready.lookups-beforeReady)
				require.Equal(t, 3, f.oracle.calls-beforeProof)
			case "proof-rejected", "native-missing-set":
				require.Equal(t, 1, ready.lookups-beforeReady)
				require.Equal(t, 1, f.oracle.calls-beforeProof)
			case "missing-set":
				require.Equal(t, 1, ready.lookups-beforeReady)
				require.Equal(t, beforeProof, f.oracle.calls)
			default:
				require.Equal(t, beforeReady, ready.lookups)
				require.Equal(t, beforeProof, f.oracle.calls)
			}
			ready.ready, f.oracle.failure = nil, nil
			control()

		})
	}
}
