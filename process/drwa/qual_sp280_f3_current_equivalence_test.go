package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SP2-80 F3, Plan L502/L544 and Part A L11043. The existing component
// fixture supplies synthetic header/proof admission, real trie evidence.
// No live validator, production admission, settlement or refund is inferred.
func TestQualSP280F3CurrentProjectionEquivalence(t *testing.T) {
	for _, producer := range []uint32{0, 1, core.MetachainShardId} {
		for _, consumer := range []uint32{0, 2, core.MetachainShardId} {
			t.Run(fmt.Sprintf("%d_to_%d", producer, consumer), func(t *testing.T) {
				f := newCanonicalTestFixture(t, producer, consumer)
				origin := f.items[0].candidate.origin
				before := f.snapshot(t)
				wantMetas := make([][]byte, len(f.w.MetaHeaders))
				for i, raw := range f.w.MetaHeaders {
					wantMetas[len(wantMetas)-1-i] = f.hash(raw)
				}
				assertProjection := func(p *canonicalResultProjection) {
					require.NotNil(t, p)
					require.Equal(t, f.hash(f.w.Account.Header), p.carryingHash)
					require.Equal(t, f.w.Account.Header, f.encode(t, p.carryingHeader))
					require.Equal(t, f.w.Account.ExecutedHeader, f.encode(t, p.executedHeader))
					require.Equal(t, f.w.Consumer, f.encode(t, p.consumerHeader))
					require.Equal(t, f.encode(t, f.metas[0]), f.encode(t, p.meta))
					require.Equal(t, wantMetas, p.metaHeaderHashes)
				}
				p, err := f.reader.readBoundedContext(f.bHash, consumer, producer, origin, f.w)
				require.NoError(t, err)
				assertProjection(p)
				// Each required native proof is still verified.
				wantProofs := len(f.metas)
				if producer != core.MetachainShardId {
					wantProofs++
				}
				require.Equal(t, wantProofs, f.oracle.calls)
				value, err := f.read()
				require.NoError(t, err)
				require.Equal(t, f.expected, value)
				slices.Reverse(f.w.MetaHeaders)
				slices.Reverse(f.w.MetaProofs)
				reordered, err := f.reader.readBoundedContext(f.bHash, consumer, producer, origin, f.w)
				require.NoError(t, err)
				assertProjection(reordered)
				require.Equal(t, p, reordered)
				// R1 shares the projection construction on the common supported
				// metachain consumer domain; supply the genuine protected fixture window.
				if consumer == core.MetachainShardId {
					_, protected := qualProtectedFixture(t, false)
					window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: f.r.codec.hasher.Size()}
					if producer == core.MetachainShardId {
						require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: p.executedHeader.GetNonce() + 1, PrevHash: origin}))
					}
					for _, m := range f.metas {
						require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: m.Nonce + 1, PrevHash: f.hash(f.encode(t, m))}))
					}
					readiness := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
					f.reader.proofs = readiness
					link := canonicalR1Inputs{limit: f.limit, window: window, shards: 3, sizes: &testscommon.FieldsSizeCheckerMock{}}
					r1, err := f.reader.readBoundedContext(f.bHash, consumer, producer, origin, f.w, link)
					require.NoError(t, err)
					assertProjection(r1)
					require.Equal(t, p, r1)
					require.Equal(t, wantProofs, readiness.lookups)
					r1Value, err := f.reader.readR1(f.bHash, consumer, producer, origin, f.originKey, f.w, f.limit, window, link.shards, link.sizes)
					require.NoError(t, err)
					require.Equal(t, value, r1Value)
					// An absent supplier is unavailable, not an observation.
					noWindow := link
					noWindow.window = nil
					unavailable, err := f.reader.readBoundedContext(f.bHash, consumer, producer, origin, f.w, noWindow)
					require.ErrorIs(t, err, ErrInvalidAccountWitness)
					require.Nil(t, unavailable)
					ambiguous, err := f.reader.readBoundedContext(f.bHash, consumer, producer, origin, f.w, link, link)
					require.ErrorIs(t, err, ErrInvalidAccountWitness)
					require.Nil(t, ambiguous)
				}
				require.Equal(t, before, f.snapshot(t))
			})
		}
	}
}

// The proof decoder and verifier are separate steps on the current reader.
// Check the ordinary positive contract and explicit policy/availability results.
func TestQualSP280F3CurrentProofOutcomes(t *testing.T) {
	f := newCanonicalTestFixture(t, 0, 1)
	h, err := f.reader.header(f.w.Account.Header, f.producer)
	require.NoError(t, err)
	hash := f.hash(f.w.Account.Header)
	p, err := f.reader.decodeProof(f.w.HeaderProof, h, hash)
	require.NoError(t, err)
	require.Equal(t, f.w.HeaderProof, f.encode(t, p))
	require.Zero(t, f.oracle.calls)
	verified, err := f.reader.proof(f.w.HeaderProof, h, hash)
	require.NoError(t, err)
	require.Equal(t, p, verified)
	require.Equal(t, 1, f.oracle.calls)
	// Dependency refusal preserves its typed error.
	f.oracle.failure = vm.ErrDRWAValidatorSetUnavailable
	verified, err = f.reader.proof(f.w.HeaderProof, h, hash)
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
	require.Nil(t, verified)
	require.Equal(t, 2, f.oracle.calls)
	verified, err = f.reader.proof(nil, h, hash)
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.Nil(t, verified)
	require.Equal(t, 2, f.oracle.calls)
	// Decision 242 is an explicit change to the supported domain, not a
	// change in native signature verification or an execution failure.
	epoch := &block.MetaBlockV3{Epoch: 4, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}}}}
	require.True(t, epoch.IsStartOfEpochBlock())
	raw := f.encode(t, epoch)
	verified, err = f.reader.proof(f.proof(t, epoch, raw), epoch, f.hash(raw))
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, verified)
	require.Equal(t, 2, f.oracle.calls)
}

// M50/M50b current-code control: reference and complete-body readers must
// observe the same exact ordered source fragments and commitment, without
// interpreting the result as value settlement, refund or source completion.
func TestQualSP280F3CurrentOriginObservation(t *testing.T) {
	f := newQualOriginBodiesFixture(t)
	origin := f.items[0].candidate.origin
	before := f.snapshot(t)
	type coordinate struct {
		epoch uint32
		round uint64
	}
	var seen []coordinate
	var stopAt int
	unavailable := errors.New("test-only activation history unavailable")
	f.reader.activation = func(epoch uint32, round uint64) error {
		seen = append(seen, coordinate{epoch, round})
		if len(seen) == stopAt {
			return unavailable
		}
		return nil
	}
	want := []coordinate{{3, 21}, {4, 200}}
	readReferences := func() ([]byte, []data.MiniBlockHeaderHandler, error) {
		return f.r.nativeOriginSCRReferences(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, f.limit)
	}
	value, references, err := readReferences()
	require.NoError(t, err)
	require.Equal(t, want, seen)
	require.Equal(t, f.expected, value)
	require.Len(t, references, len(f.mbs))
	for i, ref := range references {
		require.Equal(t, f.hash(f.mbs[i]), ref.GetHash())
		require.Equal(t, f.producer, ref.GetSenderShardID())
		require.Equal(t, f.consumer, ref.GetReceiverShardID())
		require.Equal(t, uint32(2), ref.GetTxCount())
	}
	seen = nil
	bodyValue, body, results, err := f.readBodies()
	require.NoError(t, err)
	require.Equal(t, want, seen)
	require.Equal(t, value, bodyValue)
	require.Len(t, body.MiniBlocks, len(f.mbs))
	require.Len(t, results, len(f.txs))
	for i, mb := range body.MiniBlocks {
		require.Equal(t, f.mbs[i], f.encode(t, mb))
	}
	for i, result := range results {
		require.Equal(t, f.txs[i], f.encode(t, result))
	}
	for _, n := range []int{1, 2} {
		stopAt, seen = n, nil
		proofCalls := f.oracle.calls
		value, refs, err := readReferences()
		require.ErrorIs(t, err, unavailable)
		require.Nil(t, value)
		require.Nil(t, refs)
		require.Equal(t, want[:n], seen)
		require.Equal(t, proofCalls, f.oracle.calls)
		seen = nil
		value, body, results, err := f.readBodies()
		require.ErrorIs(t, err, unavailable)
		require.Nil(t, value)
		require.Nil(t, body)
		require.Nil(t, results)
		require.Equal(t, want[:n], seen)
		require.Equal(t, proofCalls, f.oracle.calls)
	}
	stopAt, seen = 0, nil
	recovered, refs, err := readReferences()
	require.NoError(t, err)
	require.Equal(t, value, recovered)
	require.Equal(t, references, refs)
	require.Equal(t, want, seen)
	require.Equal(t, before, f.snapshot(t))
	// Native carrier view uses the same projection and returns only the
	// observation coordinates and original native bytes.
	carrier := newQualNativeCarrierFixture(t)
	observed, err := qualReadNativeCarrierObservation(carrier)
	require.NoError(t, err)
	require.Equal(t, carrier.expected, observed.originCommitment)
	require.Equal(t, carrier.bHash, observed.consumerHeaderHash)
	require.Equal(t, carrier.hash(carrier.w.Account.Header), observed.carryingHeaderHash)
	require.Equal(t, carrier.hash(carrier.w.Account.ExecutedHeader), observed.originHash)
	require.Equal(t, carrier.scrRaw, carrier.encode(t, observed.result))
	require.Equal(t, carrier.hash(carrier.miniBlockRaw), observed.miniBlockHash)
	require.Equal(t, carrier.hash(carrier.scrRaw), observed.resultHash)
	require.Equal(t, uint64(100), observed.asOfNonce)
	require.Equal(t, uint64(200), observed.asOfRound)
	require.Equal(t, uint32(4), observed.asOfEpoch)
	require.False(t, bytes.Equal(observed.result.PrevTxHash, observed.result.OriginalTxHash))
}

// TEST ONLY: report an unavailable construction dependency for an otherwise
// complete fixture. No replacement ancestry or proof validity is asserted.
type sp280F3UnavailableConstruction struct {
	*canonicalTestValidator
	err error
}

func (v *sp280F3UnavailableConstruction) IsHeaderConstructionValid(data.HeaderHandler, data.HeaderHandler) error {
	return v.err
}

func TestQualSP280F3CurrentUnavailableProjection(t *testing.T) {
	unavailable := errors.New("test-only native construction unavailable")
	cases := []struct {
		name               string
		producer, consumer uint32
		supply             func(*testing.T, *canonicalTestFixture)
		want               error
	}{
		{"B not available", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.bHash = nil }, ErrInvalidAccountWitness},
		{"consumer not loaded", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.w.Consumer = nil }, ErrInvalidAccountWitness},
		{"source not loaded", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.w.Account.ExecutedHeader = nil }, ErrInvalidAccountWitness},
		{"carrying header not loaded", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.w.Account.Header = nil }, ErrInvalidAccountWitness},
		{"source proof not loaded", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.w.HeaderProof = nil }, ErrInvalidAccountWitness},
		{"source validator unavailable", 0, 1, func(_ *testing.T, f *canonicalTestFixture) { f.oracle.failure = vm.ErrDRWAValidatorSetUnavailable }, vm.ErrDRWAValidatorSetUnavailable},
		{"meta validator unavailable", core.MetachainShardId, 1, func(_ *testing.T, f *canonicalTestFixture) { f.oracle.failure = vm.ErrDRWAValidatorSetUnavailable }, vm.ErrDRWAValidatorSetUnavailable},
		{"consumer has no meta references", 0, 1, func(t *testing.T, f *canonicalTestFixture) {
			b := &block.HeaderV3{ShardID: f.consumer, Nonce: 100, Round: 200, Epoch: 4, ChainID: []byte("unit-chain")}
			f.w.Consumer = f.encode(t, b)
			f.bHash = f.hash(f.w.Consumer)
		}, ErrInvalidAccountWitness},
		{"anchor not retained", 0, 1, func(_ *testing.T, f *canonicalTestFixture) {
			f.w.MetaHeaders = f.w.MetaHeaders[:2]
			f.w.MetaProofs = f.w.MetaProofs[:2]
		}, ErrInvalidAccountWitness},
		{"construction unavailable at shard consumer", 0, 1, func(_ *testing.T, f *canonicalTestFixture) {
			f.reader.validator = &sp280F3UnavailableConstruction{f.reader.validator.(*canonicalTestValidator), unavailable}
		}, unavailable},
		{"construction unavailable at meta consumer", 0, core.MetachainShardId, func(_ *testing.T, f *canonicalTestFixture) {
			f.reader.validator = &sp280F3UnavailableConstruction{f.reader.validator.(*canonicalTestValidator), unavailable}
		}, unavailable},
		{"confirmation not yet present", 0, 1, func(t *testing.T, f *canonicalTestFixture) {
			f.metas = f.metas[:1]
			f.rechain(t)
		}, ErrInvalidAccountWitness},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newCanonicalTestFixture(t, c.producer, c.consumer)
			before := f.snapshot(t)
			c.supply(t, f)
			p, err := f.reader.readBoundedContext(f.bHash, f.consumer, f.producer, f.items[0].candidate.origin, f.w)
			require.ErrorIs(t, err, c.want)
			require.Nil(t, p)
			require.Equal(t, before, f.snapshot(t))
		})
	}
}
