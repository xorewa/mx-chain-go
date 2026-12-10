package drwa

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/stretchr/testify/require"
)

// SP2-80, audit record of 21 November 2026 (finding TA-SP2-80-1-3): fourteen
// surviving mutants were set aside there as "result-equivalent from source
// reading (… an INFERRED judgement, confidence 0.8, not exercised)". The
// tests of this file exercise them: each either fails on the mutant (the
// guard has an effect a test can see) or records, with the inputs at the
// guard's boundary, that no input of that family distinguishes the mutant.

// M22 (nativeSCRPayloads.go, "payload: miniblock byte bound"): a stored
// miniblock larger than what is left of the byte budget is refused BEFORE the
// payload's storer is asked. Without the bound the reader clones and hashes
// the oversized miniblock and reads the second storer; the later payload
// bound refuses only when that read succeeds, and a failing read returns the
// storer's error instead of the reader's refusal.
func TestQualSP280SAuditM22OversizedStoredMiniBlockStopsBeforeThePayloadRead(t *testing.T) {
	f, _, _, miniRaw, resultRaw, _ := qualNativeMetaSCRFixture(t, nil)
	miniHash, resultHash := f.hash(miniRaw), f.hash(resultRaw)
	payloadReads := 0
	unavailable := errors.New("the payload storer was asked")
	source := &qualSCRPayloadStorage{
		mini: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) { return miniRaw, nil }},
		results: &qualSCRPayloadStorer{get: func([]byte, uint32) ([]byte, error) {
			payloadReads++
			return nil, unavailable
		}}}
	// One byte less than the two keys and the miniblock need.
	limit := len(miniHash) + len(resultHash) + len(miniRaw) - 1
	a, z, err := qualReadSCRPayloads(f.reader.accounts, source, 9, miniHash, resultHash, limit)
	require.ErrorIs(t, err, ErrInvalidAccountWitness)
	require.NotErrorIs(t, err, unavailable)
	require.Zero(t, payloadReads, "the oversized miniblock is refused before the second storage read")
	require.Nil(t, a)
	require.Nil(t, z)
	// The control: with exactly the miniblock's bytes left the payload is read.
	_, _, err = qualReadSCRPayloads(f.reader.accounts, source, 9, miniHash, resultHash, limit+1)
	require.ErrorIs(t, err, unavailable)
	require.Equal(t, 1, payloadReads)
}

// sp280SGroupInputs is the origin-group fixture with its candidates and the
// byte budget that exactly covers the payloads and the candidates.
func sp280SGroupInputs(t *testing.T) (*qualOriginBodiesFixture, []pendingFinalCandidate, int) {
	f := newQualOriginBodiesFixture(t)
	require.Len(t, f.items, 2)
	var candidates []pendingFinalCandidate
	limit := f.limit
	for _, item := range f.items {
		c := item.candidate
		candidates = append(candidates, pendingFinalCandidate{key: bytes.Clone(c.key), version: c.version,
			predecessor: bytes.Clone(c.predecessor), body: bytes.Clone(c.body), origin: bytes.Clone(c.origin)})
		encoded, err := f.r.encode(c)
		require.NoError(t, err)
		limit += len(encoded)
	}
	return f, candidates, limit
}

// M66 (nativeOriginBodies.go, "group: candidate origin"): a candidate whose
// origin is not the origin asked for is refused as the group owner's own
// refusal (errPendingFinal) while the preimages are frozen — "before any
// proof callback". Without the guard the reader goes on to the native proof
// walk and is refused later by another check, with another error.
func TestQualSP280SAuditM66CandidateOfAnotherOriginStopsBeforeTheProofWalk(t *testing.T) {
	for _, position := range []int{0, 1} {
		f, candidates, limit := sp280SGroupInputs(t)
		origin := bytes.Clone(candidates[0].origin)
		candidates[position].origin[0] ^= 0xff
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		group, body, scrs, err := f.r.nativeOriginSCRGroup(f.reader, f.bHash, f.consumer, f.producer,
			origin, f.w, candidates, f.mbs, f.txs, limit)
		require.ErrorIs(t, err, errPendingFinal, "candidate %d", position)
		require.NotErrorIs(t, err, ErrInvalidAccountWitness, "candidate %d", position)
		require.Zero(t, proofCalls, "candidate %d: refused before any proof callback", position)
		require.Nil(t, group)
		require.Nil(t, body)
		require.Nil(t, scrs)
	}
	// The control: the unaltered candidates are read, with proof callbacks.
	f, candidates, limit := sp280SGroupInputs(t)
	proofCalls := 0
	f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
	_, _, _, err := f.r.nativeOriginSCRGroup(f.reader, f.bHash, f.consumer, f.producer,
		candidates[0].origin, f.w, candidates, f.mbs, f.txs, limit)
	require.NoError(t, err)
	require.Positive(t, proofCalls)
}

// sp280SCountingHasher counts the digests a reader computes.
type sp280SCountingHasher struct {
	hashing.Hasher
	computed int
}

func (h *sp280SCountingHasher) Compute(s string) []byte {
	h.computed++
	return h.Hasher.Compute(s)
}

// M69 (nativeOriginBodies.go, "bodies: payload byte bound"): supplied
// payloads beyond the byte budget are refused before any of them is copied
// or hashed ("Bound and freeze all supplied payloads before proof callbacks
// or decoding"). Without the bound every payload is cloned and hashed before
// a later check refuses.
func TestQualSP280SAuditM69PayloadsOverTheBudgetAreNotHashed(t *testing.T) {
	f, candidates, _ := sp280SGroupInputs(t)
	counting := &sp280SCountingHasher{Hasher: f.reader.accounts.args.Hasher}
	f.reader.accounts.args.Hasher = counting
	proofCalls := 0
	f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
	total := 0
	for _, raws := range [][][]byte{f.mbs, f.txs} {
		for _, raw := range raws {
			total += len(raw)
		}
	}
	for _, limit := range []int{1, len(f.mbs[0]) - 1, total - 1} {
		counting.computed = 0
		_, body, scrs, err := f.r.nativeOriginSCRBodies(f.reader, f.bHash, f.consumer, f.producer,
			candidates[0].origin, f.w, f.mbs, f.txs, limit)
		require.ErrorIs(t, err, ErrInvalidAccountWitness, "limit %d", limit)
		require.Zero(t, counting.computed, "limit %d: no payload is hashed when the payloads exceed the budget", limit)
		require.Zero(t, proofCalls, "limit %d", limit)
		require.Nil(t, body)
		require.Nil(t, scrs)
	}
}

// M92 (nativeOriginBodies.go, "group: candidate bytes charged to budget"):
// candidates whose encodings exceed what is left of the byte budget are
// refused while the preimages are frozen — before the payloads are read and
// before any proof callback. Without the charge the reader goes on to hash
// the payloads and walk the proofs.
func TestQualSP280SAuditM92CandidatesOverTheBudgetStopBeforeThePayloads(t *testing.T) {
	f, candidates, _ := sp280SGroupInputs(t)
	first, err := f.r.encode(candidates[0])
	require.NoError(t, err)
	second, err := f.r.encode(candidates[1])
	require.NoError(t, err)
	counting := &sp280SCountingHasher{Hasher: f.reader.accounts.args.Hasher}
	f.reader.accounts.args.Hasher = counting
	// The group owner's own hasher digests each admitted candidate: a
	// candidate over the budget is not digested.
	digests := &sp280SCountingHasher{Hasher: f.r.codec.hasher}
	f.r.codec.hasher = digests
	proofCalls := 0
	f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
	for admitted, limit := range []int{len(first) - 1, len(first) + len(second) - 1} {
		counting.computed, digests.computed = 0, 0
		group, body, scrs, groupErr := f.r.nativeOriginSCRGroup(f.reader, f.bHash, f.consumer, f.producer,
			candidates[0].origin, f.w, candidates, f.mbs, f.txs, limit)
		require.ErrorIs(t, groupErr, ErrInvalidAccountWitness, "limit %d", limit)
		require.Zero(t, counting.computed, "limit %d: no payload is hashed", limit)
		require.Zero(t, proofCalls, "limit %d: no proof callback", limit)
		require.Equal(t, admitted, digests.computed, "limit %d: only the candidates within the budget are digested", limit)
		require.Nil(t, group)
		require.Nil(t, body)
		require.Nil(t, scrs)
	}
}

// M90 (nativeMetaResultObservation.go, "meta: header-proof bytes charged to
// budget"), M93 (nativeResultCarrier.go, "S1: miniblock byte bound") and M38
// (the same reader's SCR byte bound, re-expressed): the set-aside mutants for which no input of the guard's own family was
// found to differ. For every length of the bounded item from one byte to
// past the whole budget, the reader's outcome — the error, whether an
// observation is returned, the number of proof callbacks and of digests
// computed — is recorded and logged as one digest. The same test run on the
// code and on each mutant logs the same digest (evidence runs named in
// X1_SETASIDE_MUTANTS.md): the next budget check refuses the same inputs
// with the same error before any work. The test itself asserts what must
// hold in every case: an item that does not fit yields no observation, no
// proof callback and no digest.
func TestQualSP280SAuditM90M93BoundedItemsOverTheBudgetOutcomeVector(t *testing.T) {
	record := sha256.New()
	// M90: the meta observation's header proof.
	{
		f, previous, original, mbRaw, scrRaw, limit := qualNativeMetaSCRFixture(t, nil)
		counting := &sp280SCountingHasher{Hasher: f.reader.accounts.args.Hasher}
		f.reader.accounts.args.Hasher = counting
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		_, err := qualReadNativeMetaSCR(f, previous, original, mbRaw, scrRaw, f.w, limit)
		require.NoError(t, err, "the control")
		base := len(f.w.HeaderProof)
		for extra := 1; extra <= limit+2; extra++ {
			w := f.w
			w.HeaderProof = make([]byte, base+extra)
			counting.computed, proofCalls = 0, 0
			observed, readErr := qualReadNativeMetaSCR(f, previous, original, mbRaw, scrRaw, w, limit)
			fmt.Fprintf(record, "M90|%d|%v|%v|%d|%d\n", extra, readErr, observed != nil, proofCalls, counting.computed)
			require.ErrorIs(t, readErr, ErrInvalidAccountWitness, "header proof longer by %d", extra)
			require.Nil(t, observed)
			require.Zero(t, proofCalls, "header proof longer by %d", extra)
			require.Zero(t, counting.computed, "header proof longer by %d", extra)
		}
	}
	// M93: the shard-to-shard observation's supplied miniblock.
	{
		f := newQualNativeCarrierFixture(t)
		counting := &sp280SCountingHasher{Hasher: f.reader.accounts.args.Hasher}
		f.reader.accounts.args.Hasher = counting
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		_, err := qualReadNativeCarrierObservation(f)
		require.NoError(t, err, "the control")
		limit := f.carrierLimit()
		for extra := 1; extra <= limit+2; extra++ {
			oversized := append(bytes.Clone(f.miniBlockRaw), make([]byte, extra)...)
			counting.computed, proofCalls = 0, 0
			observed, readErr := f.r.readNativeSCRObservation(f.reader, f.bHash, f.consumer, f.producer,
				f.items[0].candidate.origin, f.w, oversized, f.scrRaw, limit)
			fmt.Fprintf(record, "M93|%d|%v|%v|%d|%d\n", extra, readErr, observed != nil, proofCalls, counting.computed)
			require.ErrorIs(t, readErr, ErrInvalidAccountWitness, "miniblock longer by %d", extra)
			require.Nil(t, observed)
			require.Zero(t, proofCalls, "miniblock longer by %d", extra)
			require.Zero(t, counting.computed, "miniblock longer by %d", extra)
		}
	}
	// M38, re-expressed against today's line (the supplied SCR's byte bound,
	// "len(scrRaw) > byteLimit-len(miniBlockRaw)"): the shard-to-shard
	// observation's supplied result.
	{
		f := newQualNativeCarrierFixture(t)
		counting := &sp280SCountingHasher{Hasher: f.reader.accounts.args.Hasher}
		f.reader.accounts.args.Hasher = counting
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		limit := f.carrierLimit()
		for extra := 1; extra <= limit+2; extra++ {
			oversized := append(bytes.Clone(f.scrRaw), make([]byte, extra)...)
			counting.computed, proofCalls = 0, 0
			observed, readErr := f.r.readNativeSCRObservation(f.reader, f.bHash, f.consumer, f.producer,
				f.items[0].candidate.origin, f.w, f.miniBlockRaw, oversized, limit)
			fmt.Fprintf(record, "M38|%d|%v|%v|%d|%d\n", extra, readErr, observed != nil, proofCalls, counting.computed)
			require.ErrorIs(t, readErr, ErrInvalidAccountWitness, "result longer by %d", extra)
			require.Nil(t, observed)
			require.Zero(t, proofCalls, "result longer by %d", extra)
			require.Zero(t, counting.computed, "result longer by %d", extra)
		}
	}
	t.Logf("outcome vector digest: %x", record.Sum(nil))
}

// M91 (nativeBootstrapIntentOutcome.go, "intent: identity byte bounds"): an
// origin or a consumer-block hash longer than the byte budget is refused as
// the intent reader's own refusal before the witness is examined, anything is
// copied, or a proof callback runs. Without the bounds the oversized identity
// is cloned and handed to the canonical read, and the refusal is another
// layer's.
func TestQualSP280SAuditM91OversizedIdentitiesAreTheIntentReadersOwnRefusal(t *testing.T) {
	_, body, _, _ := qualRecordBody()
	for _, which := range []string{"origin", "committed B", "intent identifier"} {
		f, records, intentID := qualBootstrapIntentOutcomeFixture(t, qualRecordFrame(body, []byte("OPEN"), nil))
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		origin, committedB, id := f.hash(f.w.Account.ExecutedHeader), f.bHash, intentID
		oversized := make([]byte, f.limit+1)
		switch which {
		case "origin":
			origin = oversized
		case "committed B":
			committedB = oversized
		default:
			id = oversized
		}
		observed, err := f.reader.readBootstrapIntent(records, committedB, f.consumer, f.producer, origin, id, f.w, f.limit)
		require.ErrorIs(t, err, errInvalidRegistrationRecord, which)
		require.NotErrorIs(t, err, ErrInvalidAccountWitness, which)
		require.Zero(t, proofCalls, which)
		require.Nil(t, observed, which)
	}
	// The control: the fixture's own identities are read.
	f, records, intentID := qualBootstrapIntentOutcomeFixture(t, qualRecordFrame(body, []byte("OPEN"), nil))
	observed, err := qualReadBootstrapIntent(f, records, intentID, f.w)
	require.NoError(t, err)
	require.NotNil(t, observed)
}

// M70 and M74 (nativeBootstrapIntentOutcome.go, "intent: id size" and
// "intent: codec bound"), re-expressed against today's lines: an intent
// identifier that is not a digest of the records' hasher, and a records codec
// without a record bound, are each refused as the intent reader's own
// refusal before any proof callback. Without either guard the reader walks
// the native proofs first and is refused afterwards.
func TestQualSP280SAuditM70M74IntentIdentitySizeAndCodecBoundStopBeforeTheProofWalk(t *testing.T) {
	_, body, _, _ := qualRecordBody()
	for _, which := range []string{"identifier one byte short", "identifier one byte long", "codec without a record bound"} {
		f, records, intentID := qualBootstrapIntentOutcomeFixture(t, qualRecordFrame(body, []byte("OPEN"), nil))
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		id := bytes.Clone(intentID)
		switch which {
		case "identifier one byte short":
			id = id[:len(id)-1]
		case "identifier one byte long":
			id = append(id, 0)
		default:
			records.maxBytes = 0
		}
		observed, err := qualReadBootstrapIntent(f, records, id, f.w)
		require.ErrorIs(t, err, errInvalidRegistrationRecord, which)
		require.Zero(t, proofCalls, "%s: refused before any proof callback", which)
		require.Nil(t, observed, which)
	}
}

// M03, M32, M50, M50b (the "exactly one execution result for the origin"
// guards of the metachain observation, the shard-to-shard observation and
// the origin references): the carrying header is altered so that it names
// the origin twice, or not at all, and each reader's outcome — error,
// result, proof callbacks — is recorded as one vector whose digest is
// logged. The test asserts that every such header is refused. Run on the
// code and on each of the four mutants (evidence runs in
// X1_SETASIDE_MUTANTS.md) the digest shows whether the guard's removal is
// visible for these inputs: the canonical read below these readers requires
// exactly one result whose header hash is the executed header's
// (ResultAccountReader.executionRoot) and that hash to be the origin
// (canonicalResult.go), so the guards are reached only with a count of one.
func TestQualSP280SAuditOriginUniquenessOutcomeVector(t *testing.T) {
	record := sha256.New()
	alterations := map[string]func(t *testing.T, results []*block.ExecutionResult) []*block.ExecutionResult{
		"the origin's result twice": func(_ *testing.T, r []*block.ExecutionResult) []*block.ExecutionResult {
			return append(r, r[0])
		},
		"the origin's result twice, the copy without references": func(t *testing.T, r []*block.ExecutionResult) []*block.ExecutionResult {
			base := *r[0].BaseExecutionResult
			return append(r, &block.ExecutionResult{BaseExecutionResult: &base})
		},
		"no result of the origin": func(_ *testing.T, r []*block.ExecutionResult) []*block.ExecutionResult {
			base := *r[0].BaseExecutionResult
			base.HeaderHash = append([]byte{}, base.HeaderHash...)
			base.HeaderHash[0] ^= 0xff
			other := &block.ExecutionResult{BaseExecutionResult: &base}
			_ = other.SetMiniBlockHeadersHandlers(r[0].GetMiniBlockHeadersHandlers())
			return []*block.ExecutionResult{other}
		},
		"no result at all": func(_ *testing.T, _ []*block.ExecutionResult) []*block.ExecutionResult { return nil },
	}
	names := []string{"the origin's result twice", "the origin's result twice, the copy without references", "no result of the origin", "no result at all"}
	for _, name := range names {
		// The shard-to-shard observation (M32) and the references (M50, M50b).
		f := newQualNativeCarrierFixture(t)
		origin := bytes.Clone(f.items[0].candidate.origin)
		f.h.ExecutionResults = alterations[name](t, f.h.ExecutionResults)
		f.reseal(t)
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		limit := f.carrierLimit() + 1<<16
		root, journal := qualSP224State(t, f.s)
		observed, err := f.r.readNativeSCRObservation(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, f.miniBlockRaw, f.scrRaw, limit)
		fmt.Fprintf(record, "S1|%s|%v|%v|%d\n", name, err, observed != nil, proofCalls)
		require.ErrorIs(t, err, ErrInvalidAccountWitness, "S1: %s", name)
		require.Nil(t, observed, "S1: %s", name)
		after, at := qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		proofCalls = 0
		root, journal = qualSP224State(t, f.s)
		value, references, err := f.r.nativeOriginSCRReferences(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, limit)
		fmt.Fprintf(record, "references|%s|%v|%d|%d|%d\n", name, err, len(value), len(references), proofCalls)
		require.ErrorIs(t, err, ErrInvalidAccountWitness, "references: %s", name)
		require.Nil(t, value, "references value: %s", name)
		require.Nil(t, references, "references: %s", name)
		after, at = qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	for _, name := range names[:1] {
		// The metachain observation (M03): the origin's result twice.
		f, previous, original, mbRaw, scrRaw, limit := qualNativeMetaSCRFixture(t, nil)
		h, err := f.reader.header(f.w.Account.Header, f.producer)
		require.NoError(t, err)
		meta := h.(*block.MetaBlockV3)
		meta.ExecutionResults = append(meta.ExecutionResults, meta.ExecutionResults[0])
		f.w.Account.Header = f.encode(t, meta)
		f.metas[0] = meta
		f.rechain(t)
		proofCalls := 0
		f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofCalls++ }}
		root, journal := qualSP224State(t, f.s)
		observed, err := qualReadNativeMetaSCR(f, previous, original, mbRaw, scrRaw, f.w, limit+1<<16)
		fmt.Fprintf(record, "meta|%s|%v|%v|%d\n", name, err, observed != nil, proofCalls)
		require.ErrorIs(t, err, ErrInvalidAccountWitness, "meta: %s", name)
		require.Nil(t, observed, "meta: %s", name)
		after, at := qualSP224State(t, f.s)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	t.Logf("outcome vector digest: %x", record.Sum(nil))
}

// sp280SRewritingHasher calls a function after its n-th digest.
type sp280SRewritingHasher struct {
	hashing.Hasher
	computed, at int
	after        func()
}

func (h *sp280SRewritingHasher) Compute(s string) []byte {
	out := h.Hasher.Compute(s)
	h.computed++
	if h.computed == h.at && h.after != nil {
		h.after()
	}
	return out
}

// M50 and M50b again, with the input Lane H's second reading named: the
// origin references reader gives the caller's witness to the canonical read
// and afterwards decodes the carrying header AGAIN from the caller's slice to
// count the origin's results (the other two readers count on their own
// copy). A collaborator called inside the read that rewrites the carrying
// header in place, at the same length, can therefore show the second decode
// a header the read never authenticated: another result's header hash
// overwritten by the origin's (two results of the origin), or the origin's
// result renamed (none). The collaborators the read calls are the proof
// verifier and the hasher; the rewrite is made after each of their calls in
// turn, the last digest of the read included. The reader must never return
// anything but what the read authenticated: it refuses, or — if it works on
// its own copy of the witness, as Lane H's correction of DEFECTS 42 makes it
// — it returns exactly the control's answer. On the reader that decodes the
// caller's slice again, the count of the origin's results is the only check
// between a rewrite after the read's last use of the header and the returned
// references.
func TestQualSP280SAuditM50M50bCarryingHeaderRewrittenDuringTheRead(t *testing.T) {
	build := func(t *testing.T) (*qualNativeCarrierFixture, []byte, []byte) {
		f := newQualNativeCarrierFixture(t)
		origin := bytes.Clone(f.items[0].candidate.origin)
		// A second result, of another executed header, with its own reference.
		base := *f.h.ExecutionResults[0].BaseExecutionResult
		other := f.hash(f.encode(t, &block.HeaderV3{Nonce: 12, Round: 22, Epoch: 3, ShardID: f.producer, ChainID: []byte("unit-chain")}))
		base.HeaderHash = bytes.Clone(other)
		base.HeaderNonce, base.HeaderRound = 12, 22
		second := &block.ExecutionResult{BaseExecutionResult: &base}
		require.NoError(t, second.SetMiniBlockHeadersHandlers(f.h.ExecutionResults[0].GetMiniBlockHeadersHandlers()))
		f.h.ExecutionResults = append(f.h.ExecutionResults, second)
		f.reseal(t)
		require.Equal(t, 1, bytes.Count(f.w.Account.Header, origin), "the origin's hash stands once in the carrying header")
		require.Equal(t, 1, bytes.Count(f.w.Account.Header, other))
		return f, origin, other
	}
	limit := func(f *qualNativeCarrierFixture) int { return f.carrierLimit() + 1<<16 }
	// The control, and the number of digests and proof callbacks of one read.
	f, origin, _ := build(t)
	counting := &sp280SRewritingHasher{Hasher: f.reader.accounts.args.Hasher}
	f.reader.accounts.args.Hasher = counting
	proofs := 0
	f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() { proofs++ }}
	authenticated, references, err := f.r.nativeOriginSCRReferences(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, limit(f))
	require.NoError(t, err)
	require.Len(t, references, 1, "only the origin's reference, not the other result's")
	wanted := references[0].GetHash()
	digests := counting.computed
	require.Positive(t, digests)
	require.Positive(t, proofs)

	refusedAfterTheRead := 0
	for _, rewrite := range []string{"another result renamed to the origin", "the origin's result renamed"} {
		for _, hook := range []string{"digest", "proof"} {
			positions := digests
			if hook == "proof" {
				positions = proofs
			}
			for at := 1; at <= positions; at++ {
				f, origin, other := build(t)
				rewritten := false
				apply := func() {
					if rewritten {
						return
					}
					rewritten = true
					raw := f.w.Account.Header
					if rewrite == "another result renamed to the origin" {
						copy(raw[bytes.Index(raw, other):], origin)
					} else {
						copy(raw[bytes.Index(raw, origin):], other)
					}
				}
				if hook == "digest" {
					f.reader.accounts.args.Hasher = &sp280SRewritingHasher{Hasher: f.reader.accounts.args.Hasher, at: at, after: apply}
				} else {
					calls := 0
					f.reader.proofs = &qualMetaProofMutator{f.reader.proofs, func() {
						if calls++; calls == at {
							apply()
						}
					}}
				}
				value, references, err := f.r.nativeOriginSCRReferences(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, limit(f))
				require.True(t, rewritten, "%s after %s %d", rewrite, hook, at)
				// Either the rewritten header is refused, or the reader worked
				// on its own copy of what the read authenticated and returns
				// exactly the control's answer. Never anything else: not two
				// references, not none, not another one.
				if err == nil {
					require.Equal(t, authenticated, value, "%s after %s %d of %d", rewrite, hook, at, positions)
					require.Len(t, references, 1, "%s after %s %d of %d: only what the read authenticated", rewrite, hook, at, positions)
					require.Equal(t, wanted, references[0].GetHash(), "%s after %s %d of %d", rewrite, hook, at, positions)
				} else {
					require.Nil(t, value)
					require.Nil(t, references)
				}
				if hook == "digest" && at == digests {
					refusedAfterTheRead++
				}
			}
		}
	}
	require.Equal(t, 2, refusedAfterTheRead, "both rewrites were also made after the read's last digest")
}
