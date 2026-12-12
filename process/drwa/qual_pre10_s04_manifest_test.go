package drwa

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are isolated dependency-material reader tests. The three labels
// are test-only reference fields, not selected D01 reference identities.
// No S02 appointment, G3 ACK, schema admission, gas price or funding is
// established by the fixture.
func TestQualPre10S04InterpretationMaterial(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	contents := [][]byte{[]byte("labelled test profile bytes"), []byte("labelled test schema bytes"), []byte("labelled test gas bytes")}
	makeReference := func(i int) LocalDependencyReference {
		return LocalDependencyReference{Kind: []byte("S04-test-only-kind"), ID: []byte{byte(i + 1)},
			Version: []byte{1}, Hash: w.c.hasher.Compute(string(contents[i]))}
	}
	refs := D01EnrollmentInterpretationReferences{Profile: makeReference(0), Schema: makeReference(1), Gas: makeReference(2)}
	digest := sha256.Sum256(contents[0])
	for _, ref := range []LocalDependencyReference{refs.Profile, refs.Schema, refs.Gas} {
		before, journal := qualSP224State(t, w.store)
		before = bytes.Clone(before)
		got, err := w.producer.resolveD01InterpretationMaterial(ref)
		require.ErrorIs(t, err, errCurrentLocalDependency)
		require.Nil(t, got)
		after, pos := qualSP224State(t, w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, pos)
	}
	for i, ref := range []LocalDependencyReference{refs.Profile, refs.Schema, refs.Gas} {
		// Existing native protected writer, owner journal. No new keyspace.
		require.NoError(t, w.boundary.Execute(func() (*vmcommon.VMOutput, error) {
			return nil, w.gate.installDependency(ref, contents[i])
		}))
	}
	_, err := w.store.Commit()
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.store)
	before = bytes.Clone(before)
	unchanged := func() {
		root, pos := qualSP224State(t, w.store)
		require.Equal(t, before, root)
		require.Equal(t, journal, pos)
	}
	require.NoError(t, w.producer.verifyD01InterpretationMaterial(refs, digest))
	unchanged()
	for i, ref := range []LocalDependencyReference{refs.Profile, refs.Schema, refs.Gas} {
		got, e := w.producer.resolveD01InterpretationMaterial(ref)
		require.NoError(t, e)
		require.Equal(t, contents[i], got)
		unchanged()
	}
	for _, bad := range []struct {
		refs   D01EnrollmentInterpretationReferences
		digest [32]byte
	}{
		{refs, [32]byte{}},
		{refs, sha256.Sum256(contents[1])},
		{D01EnrollmentInterpretationReferences{Schema: refs.Schema, Gas: refs.Gas}, digest},
		{D01EnrollmentInterpretationReferences{Profile: refs.Profile, Gas: refs.Gas}, digest},
		{D01EnrollmentInterpretationReferences{Profile: refs.Profile, Schema: refs.Schema}, digest},
	} {
		require.ErrorIs(t, w.producer.verifyD01InterpretationMaterial(bad.refs, bad.digest), errCurrentLocalDependency)
		unchanged()
	}
	for _, change := range []func(*LocalDependencyReference){
		func(r *LocalDependencyReference) { r.Version = []byte{2} },
		func(r *LocalDependencyReference) { r.ID = []byte("different reference") },
		func(r *LocalDependencyReference) { r.Hash = bytes.Repeat([]byte{0x67}, w.c.hasher.Size()) },
	} {
		bad := refs.Schema
		change(&bad)
		got, e := w.producer.resolveD01InterpretationMaterial(bad)
		require.ErrorIs(t, e, errCurrentLocalDependency)
		require.Nil(t, got)
		unchanged()
	}
	require.NoError(t, w.producer.verifyD01InterpretationMaterial(refs, digest))
	unchanged()

	// No profile/assessment/currentization supplier or prior owner can be
	// inferred merely from locally present dependency material.
	manifest, err := w.producer.resolveD01EnrollmentManifest(nil, w.ctx, nil, nil)
	require.ErrorIs(t, err, errD01Enrollment)
	require.Nil(t, manifest)
	unchanged()
	require.ErrorIs(t, w.producer.verifyD01EnrollmentReplicaPrior(w.ctx, nil, nil, nil), errD01Enrollment)
	unchanged()

	// Even the original D01 assessment owner cannot invent versioned
	// reference identities merely from its authenticated assessment API.
	header, shard := w.ctx.HeaderIdentity()
	f := &FinalityImport{args: ArgsFinalityImport{
		Accounts: w.store, SelfShardID: shard, MetaControlInitial: &ArgsMetaControlInitial{},
	}}
	require.True(t, f.initialProfileConstructionAllowed())
	_, supplied := w.owner.source.(d01EnrollmentAssessmentReferencesSource)
	require.False(t, supplied)
	coordinates := &d01EnrollmentReplicaCoordinates{consumer: shard, consumerIdentity: header}
	manifest, err = w.producer.resolveD01EnrollmentManifest(nil, w.ctx, f, coordinates)
	require.ErrorIs(t, err, errInvalidMetaContext)
	require.Nil(t, manifest)
	unchanged()
	require.ErrorIs(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var e error
		manifest, e = w.producer.resolveD01EnrollmentManifest(op, w.ctx, f, coordinates)
		return nil, e
	}), errD01Enrollment)
	require.Nil(t, manifest)
	unchanged()
	for _, variant := range []struct {
		reader   *d01EnrollmentProducer
		ctx      *HeaderTimeContext
		finality *FinalityImport
	}{
		{w.producer, nil, f},
		{w.producer, w.ctx, &FinalityImport{args: ArgsFinalityImport{
			Accounts: w.store, SelfShardID: 0, MetaControlInitial: &ArgsMetaControlInitial{},
		}}},
	} {
		require.ErrorIs(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			var e error
			manifest, e = variant.reader.resolveD01EnrollmentManifest(op, variant.ctx, variant.finality, coordinates)
			return nil, e
		}), errD01Enrollment)
		require.Nil(t, manifest)
		unchanged()
	}
}

// Isolated shared O52 commitment test: reference identities in this test
// are labels, not a selected production representation or evidence of S02.
func TestQualPre10S04ManifestBinding(t *testing.T) {
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, _, _ := w.enrollment(t)
	c := w.c
	digest := func(s string) []byte { return c.hasher.Compute(s) }
	cx := &d01EnrollmentReplicaCoordinates{
		scope: body.scope, key: w.producer.enrollmentKey(body.scope), original: digest("labelled origin"),
		target: digest("labelled target"), requiredSet: digest("labelled roster"),
		authorities: [2]LocalDependencyReference{
			programmeAuthorityDependencyReference(body.cda),
			programmeAuthorityDependencyReference(body.fca),
		},
	}
	ref := func(s string) LocalDependencyReference {
		return LocalDependencyReference{Kind: []byte("S04 test label"), ID: []byte(s), Version: []byte{1}, Hash: digest(s)}
	}
	m := &d01EnrollmentDependencyManifest{
		scope: cx.scope, key: cx.key, original: cx.original, target: cx.target, requiredSet: cx.requiredSet,
		assessment:     []LocalDependencyReference{ref("assessment")},
		interpretation: D01EnrollmentInterpretationReferences{Profile: ref("profile"), Schema: ref("schema"), Gas: ref("gas")},
	}
	// Same one common commitment, over independently enumerated required
	// references. The accepted direct helper result asserts structure only.
	expected, err := LocalDependencyCommitment(c.hasher, []LocalDependencyReference{
		cx.authorities[0], cx.authorities[1], ref("assessment"), ref("profile"), ref("schema"), ref("gas"),
	})
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func() {
		got, pos := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, pos)
	}
	control := func() {
		got, e := cx.withManifest(c, m)
		require.NoError(t, e)
		require.Equal(t, expected, got)
		unchanged()
	}
	control()
	for _, bad := range []func(*d01EnrollmentDependencyManifest){
		func(v *d01EnrollmentDependencyManifest) { v.scope = []byte("another scope") },
		func(v *d01EnrollmentDependencyManifest) { v.key = []byte("another key") },
		func(v *d01EnrollmentDependencyManifest) { v.original = digest("another origin") },
		func(v *d01EnrollmentDependencyManifest) { v.target = digest("another target") },
		func(v *d01EnrollmentDependencyManifest) { v.requiredSet = digest("another roster") },
		func(v *d01EnrollmentDependencyManifest) { v.assessment = nil },
		func(v *d01EnrollmentDependencyManifest) { v.assessment = []LocalDependencyReference{cx.authorities[0]} },
		func(v *d01EnrollmentDependencyManifest) { v.interpretation.Profile = LocalDependencyReference{} },
		func(v *d01EnrollmentDependencyManifest) { v.interpretation.Schema = LocalDependencyReference{} },
		func(v *d01EnrollmentDependencyManifest) { v.interpretation.Gas = LocalDependencyReference{} },
		func(v *d01EnrollmentDependencyManifest) {
			v.interpretation.Gas.ID = bytes.Repeat([]byte{1}, c.maxBytes)
		},
	} {
		detached := *m
		bad(&detached)
		got, e := cx.withManifest(c, &detached)
		require.ErrorIs(t, e, errCurrentLocalDependency)
		require.Nil(t, got)
		unchanged()
		control()
	}
}

// The authenticated prior is exercised using the existing native capture,
// chain, time and trie readers. The stored envelope is a labelled physical
// fixture, not evidence of a D01 delivery or final ACK.
func TestQualPre10S04EnrollmentFirstUseParent(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		name := "legacy"
		if balanced {
			name = "balanced"
		}
		t.Run(name, func(t *testing.T) {
			w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
			body, cda, fca := w.enrollment(t)
			proof := w.admit(t, body.statement)
			digest, err := w.producer.controlDigest(body.statement, proof)
			require.NoError(t, err)
			key, raw, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof,
				qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest))
			require.NoError(t, err)
			original := w.c.hasher.Compute("labelled source execution")
			encoded, err := (&pendingFinalRecords{codec: w.c}).encode(pendingFinalCandidate{key: key, body: raw, origin: original})
			require.NoError(t, err)
			physical, err := (&pendingFinalRecords{codec: w.c}).key("final", key)
			require.NoError(t, err)
			for _, inParent := range []bool{true, false} {
				label := "prior-present"
				if !inParent {
					label = "only-live"
				}
				t.Run(label, func(t *testing.T) {
					native, _ := qualProtectedFixture(t, balanced)
					store := &qualNativeStore{AccountsAdapter: native.adb}
					gate := sp238Gate(t, store)
					if inParent {
						qualRecordPut(t, store, physical, encoded)
					}
					root, e := store.Commit()
					require.NoError(t, e)
					const shard uint32 = 1
					parent := &block.HeaderV3{ShardID: shard, Epoch: 10, Nonce: 1, Round: 1, TimestampMs: 10}
					hash, e := core.CalculateHash(gate.codec.marshaller, gate.codec.hasher, parent)
					require.NoError(t, e)
					chain, e := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
					require.NoError(t, e)
					chain.SetLastExecutionInfo(parent, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
						HeaderHash: hash, HeaderNonce: parent.Nonce, HeaderRound: parent.Round, HeaderEpoch: parent.Epoch, RootHash: root,
					}})
					h := &block.HeaderV3{ShardID: shard, Epoch: 10, Nonce: 2, Round: 2, TimestampMs: 20, PrevHash: hash}
					identity, e := core.CalculateHash(gate.codec.marshaller, gate.codec.hasher, h)
					require.NoError(t, e)
					clock, _ := qualHeaderTimeOwnerAndFlags(t)
					ctx, e := clock.Begin(h)
					require.NoError(t, e)
					t.Cleanup(func() { clock.End(ctx) })
					args := ArgsFinalityImport{Accounts: store, Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher,
						MaxRecordBytes: gate.codec.maxBytes, SelfShardID: shard, RecipientProofTrieDepth: 5,
						Activation: func(uint32, uint64) error { return nil }}
					prior := newNativeExecutionPriorReader(args, chain, native.args.EnableEpochsHandler)
					require.NotNil(t, prior)
					captured, e := prior.capture(h, identity)
					require.NoError(t, e)
					require.NotNil(t, captured)
					prior.publish(captured)
					f := &FinalityImport{args: args, holderPrior: prior}
					// Same D01 decoder and local writer geometry; no new
					// installed source or currentization is exercised.
					p := *w.producer
					p.gate, p.time = gate, qualClockSource(clock, store)
					coords := &d01EnrollmentReplicaCoordinates{scope: body.scope, key: key, original: original,
						envelope: encoded, target: w.c.hasher.Compute(string(encoded)), consumer: shard, consumerIdentity: identity}
					if !inParent {
						// Same record visible now, but it was absent in
						// the selected authenticated execution parent.
						qualRecordPut(t, store, physical, encoded)
					}
					before, journal := qualSP224State(t, store)
					before = bytes.Clone(before)
					unchanged := func() {
						got, pos := qualSP224State(t, store)
						require.Equal(t, before, got)
						require.Equal(t, journal, pos)
					}
					enrollmentHash := w.c.hasher.Compute(string(raw))
					if inParent {
						require.NoError(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash))
						unchanged()
						if balanced {
							base := prior.codec.marshaller
							leafRead := &qualPre10S04PriorLeafFault{Marshalizer: base, fault: qualPre10S04PriorReadFault}
							prior.codec.marshaller = leafRead
							require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash), qualPre10S04PriorReadFault)
							require.Equal(t, 1, leafRead.calls)
							unchanged()
							prior.codec.marshaller = base
							require.NoError(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash))
							unchanged()
						}
						// The later S03 join uses the decoded enrollment record
						// digest, not the target digest of its physical envelope.
						for _, bad := range [][]byte{nil, coords.target, w.c.hasher.Compute("another enrollment")} {
							require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, bad), errD01Enrollment)
							unchanged()
							require.NoError(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash))
							unchanged()
						}
						require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(nil, f, coords, enrollmentHash), errD01Enrollment)
						unchanged()
						detached := *coords
						detached.envelope = nil
						require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, &detached, enrollmentHash), errD01Enrollment)
						unchanged()
						detached = *coords
						detached.consumer = 0
						require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, &detached, enrollmentHash), errD01Enrollment)
						unchanged()
						require.NoError(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash))
						unchanged()
					} else {
						require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash), errD01Enrollment)
						unchanged()
					}
					prior.publish(nil)
					require.ErrorIs(t, p.verifyD01EnrollmentReplicaPrior(ctx, f, coords, enrollmentHash), ErrHolderDecisionAdmission)
					unchanged()
				})
			}
		})
	}
}
