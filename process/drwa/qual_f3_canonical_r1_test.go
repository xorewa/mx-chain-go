package drwa

import (
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// These are reader unit tests with the existing unit proof oracle, not
// cryptographic proof qualification or the live consuming-transaction fixture.
type qualF3ProofReadiness struct {
	*canonicalTestProofVerifier
	ready   error
	lookups int
}

func (p *qualF3ProofReadiness) RequireDRWASigningSet(uint32, uint32) error {
	p.lookups++
	return p.ready
}

func TestQualF3CanonicalR1Reader(t *testing.T) {
	for _, name := range []string{"present", "absent", "out of window", "one descendant", "old epoch", "epoch start", "invalid shard", "short proof", "hash mismatch", "broken link", "H absent", "proof rejected H", "proof rejected M", "proof rejected C1", "proof rejected C2", "missing set", "root proof mismatch"} {
		t.Run(name, func(t *testing.T) {
			f := newCanonicalTestFixture(t, 0, core.MetachainShardId)
			_, protected := qualProtectedFixture(t, false)
			window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: f.r.codec.hasher.Size()}
			oracle := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
			f.reader.proofs = oracle
			switch name {
			case "old epoch":
				f.metas[0].Epoch = 2
				f.rechain(t)
			case "epoch start":
				f.metas[0].EpochStart.LastFinalizedHeaders = []block.EpochStartShardData{{ShardID: 0}}
				f.rechain(t)
			case "broken link":
				f.metas[1].PrevHash = f.hash([]byte("different unit ancestor"))
				f.w.MetaHeaders[1] = f.encode(t, f.metas[1])
				f.w.MetaProofs[1] = f.proof(t, f.metas[1], f.w.MetaHeaders[1])
			case "H absent":
				f.metas[0].ShardInfoProposal = nil
				f.rechain(t)
			}
			for i, h := range f.metas {
				if name == "absent" && i == 0 {
					continue
				}
				digest := f.hash(f.w.MetaHeaders[i])
				if name == "hash mismatch" && i == 0 {
					digest = f.hash([]byte("different rooted entry"))
				}
				require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: h.Nonce + 1, PrevHash: digest}))
			}
			producer := f.producer
			switch name {
			case "out of window":
				b := &block.MetaBlockV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(b, f.w.Consumer))
				b.Nonce += window.entries
				f.w.Consumer = f.encode(t, b)
				f.bHash = f.hash(f.w.Consumer)
			case "one descendant":
				f.w.MetaHeaders = f.w.MetaHeaders[:2]
				f.w.MetaProofs = f.w.MetaProofs[:2]
			case "invalid shard":
				producer = 1
				oracle.ready = vm.ErrDRWAValidatorSetUnavailable
			case "short proof":
				f.w.MetaProofs[1] = nil
				oracle.ready = vm.ErrDRWAValidatorSetUnavailable
			case "proof rejected H":
				f.oracle.failure = errors.New("native proof oracle refused")
			case "proof rejected M", "proof rejected C1", "proof rejected C2":
				index := map[string]int{"proof rejected M": 0, "proof rejected C1": 1, "proof rejected C2": 2}[name]
				p := &block.HeaderProof{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(p, f.w.MetaProofs[index]))
				p.AggregatedSignature = []byte("unit proof oracle rejects")
				f.w.MetaProofs[index] = f.encode(t, p)
			case "missing set":
				oracle.ready = vm.ErrDRWAValidatorSetUnavailable
			case "root proof mismatch":
				f.w.Account.DataProof = nil
			}
			f.rebudget()
			origin := f.hash(f.w.Account.ExecutedHeader)
			value, readErr := f.reader.readR1(f.bHash, f.consumer, producer, origin, f.originKey, f.w, f.limit, window, 1,
				&testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool {
					return len(p.GetAggregatedSignature()) != 0
				}})
			switch name {
			case "present":
				require.NoError(t, readErr)
				require.Equal(t, f.expected, value)
				require.Equal(t, 4, f.oracle.calls)
			case "missing set":
				require.ErrorIs(t, readErr, vm.ErrDRWAValidatorSetUnavailable)
				require.Nil(t, value)
			default:
				require.Error(t, readErr)
				require.NotErrorIs(t, readErr, vm.ErrDRWAValidatorSetUnavailable)
				require.Nil(t, value)
				if !strings.HasPrefix(name, "proof rejected") && name != "root proof mismatch" {
					require.Zero(t, oracle.lookups, "content and membership preflight precede native signing-set lookup")
				}
			}
		})
	}
}

func TestQualF3CanonicalR1MetaProducer(t *testing.T) {
	for _, absent := range []bool{false, true} {
		f := newCanonicalTestFixture(t, core.MetachainShardId, core.MetachainShardId)
		_, protected := qualProtectedFixture(t, false)
		window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: f.r.codec.hasher.Size()}
		oracle := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
		f.reader.proofs = oracle
		origin := f.hash(f.w.Account.ExecutedHeader)
		s := &block.MetaBlockV3{}
		require.NoError(t, f.r.codec.marshaller.Unmarshal(s, f.w.Account.ExecutedHeader))
		if !absent {
			require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: s.Nonce + 1, PrevHash: origin}))
		}
		for i, h := range f.metas {
			require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: h.Nonce + 1, PrevHash: f.hash(f.w.MetaHeaders[i])}))
		}
		value, readErr := f.reader.readR1(f.bHash, f.consumer, f.producer, origin, f.originKey, f.w, f.limit, window, 1, &testscommon.FieldsSizeCheckerMock{})
		if absent {
			require.Error(t, readErr)
			require.Nil(t, value)
			require.Zero(t, oracle.lookups)
		} else {
			require.NoError(t, readErr)
			require.Equal(t, f.expected, value)
			require.Equal(t, 3, f.oracle.calls)
		}
	}
}

func TestQualF3R1ContentDenials(t *testing.T) {
	for _, name := range []string{"bad consumer", "bad executed", "bad carrying", "bad B hash", "bad origin hash", "bad meta", "bad meta proof", "bad H proof", "size refusal", "budget", "wrong consumer", "no verifier readiness", "native epoch lookup", "native construction", "duplicate projection", "result root mismatch"} {
		t.Run(name, func(t *testing.T) {
			f := newCanonicalTestFixture(t, 0, core.MetachainShardId)
			_, protected := qualProtectedFixture(t, false)
			window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: f.r.codec.hasher.Size()}
			oracle := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
			f.reader.proofs = oracle
			if name == "native construction" {
				f.metas[2].PrevRandSeed = []byte("incorrect predecessor randomness")
				f.w.MetaHeaders[2] = f.encode(t, f.metas[2])
				f.w.MetaProofs[2] = f.proof(t, f.metas[2], f.w.MetaHeaders[2])
				b := &block.MetaBlockV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(b, f.w.Consumer))
				b.PrevHash = f.hash(f.w.MetaHeaders[2])
				f.w.Consumer = f.encode(t, b)
				f.bHash = f.hash(f.w.Consumer)
			} else if name == "duplicate projection" {
				f.metas[1].ShardInfo = f.metas[0].ShardInfo
				f.metas[1].ShardInfoProposal = f.metas[0].ShardInfoProposal
				f.rechain(t)
			} else if name == "result root mismatch" {
				h := &block.HeaderV3{}
				require.NoError(t, f.r.codec.marshaller.Unmarshal(h, f.w.Account.Header))
				h.ExecutionResults[0].BaseExecutionResult.RootHash = f.hash([]byte("other rooted result"))
				f.w.Account.Header = f.encode(t, h)
				f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
				f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
				f.rechain(t)
			}
			for i, h := range f.metas {
				require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: h.Nonce + 1, PrevHash: f.hash(f.w.MetaHeaders[i])}))
			}
			origin := f.hash(f.w.Account.ExecutedHeader)
			sizes := &testscommon.FieldsSizeCheckerMock{}
			consumer := f.consumer
			switch name {
			case "bad consumer":
				f.w.Consumer = []byte{0xff}
			case "bad executed":
				f.w.Account.ExecutedHeader = []byte{0xff}
			case "bad carrying":
				f.w.Account.Header = []byte{0xff}
			case "bad B hash":
				f.bHash = f.hash([]byte("other B"))
			case "bad origin hash":
				origin = f.hash([]byte("other S"))
			case "bad meta":
				f.w.MetaHeaders[0] = []byte{0xff}
			case "bad meta proof":
				f.w.MetaProofs[0] = []byte{0xff}
			case "bad H proof":
				f.w.HeaderProof = []byte{0xff}
			case "size refusal":
				sizes.IsProofSizeValidCalled = func(data.HeaderProofHandler) bool { return false }
			case "wrong consumer":
				consumer = 0
			case "no verifier readiness":
				f.reader.proofs = f.oracle
			case "native epoch lookup":
				f.oracle.failure = nodesCoordinator.ErrEpochNodesConfigDoesNotExist
			}
			f.rebudget()
			if name == "budget" {
				f.limit = 0
			}
			value, err := f.reader.readR1(f.bHash, consumer, f.producer, origin, f.originKey, f.w, f.limit, window, 1, sizes)
			require.Error(t, err)
			require.Nil(t, value)
			if name == "native epoch lookup" {
				require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
			} else {
				require.NotErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
			}
		})
	}
}
